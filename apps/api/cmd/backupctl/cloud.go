package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tunnexio/tunnex/apps/api/db/sqlc"
	"github.com/tunnexio/tunnex/apps/api/internal/backupcloud"
	"github.com/tunnexio/tunnex/apps/api/internal/dbconn"
)

// BKP-UX-2 D5. The cloud copy subcommands the host runs:
//
//	backupctl upload --name NAME --size BYTES < file
//	backupctl fetch --name NAME [--destination-stdin] > file
//	backupctl list [--destination-stdin]
//	backupctl destination-check [--destination-stdin]
//	backupctl prune < names
//
// Exit codes: 0 done, 2 the master key does not open the copy, 3 no
// destination is set, 4 the operation failed (the last stderr line is
// reason=<code>), 64 usage. No secret, provider answer or file content is
// ever printed on stderr.

const (
	exitCloudKey           = 2
	exitCloudNotConfigured = 3
	exitCloudFailed        = 4
	exitCloudUsage         = 64

	cloudTransferTimeout = 12 * time.Hour
	cloudShortTimeout    = 5 * time.Minute
	maxPruneNames        = 1000
)

type cloudEnv struct {
	master []byte
	// load returns the saved destination and whether there is one.
	load func(context.Context) (backupcloud.Destination, bool, error)
}

var cloudSentences = map[string]string{
	backupcloud.ReasonDenied:          "The storage service refused the credentials. Check the access key and its permissions in Settings, Backups, Cloud copy.",
	backupcloud.ReasonNotFound:        "The storage service has no such bucket or container, or this backup is not in it. Check the destination, or list the backups in it with ./upgrade.sh --list-cloud.",
	backupcloud.ReasonUnreachable:     "The storage service could not be reached from this server, or stopped answering. Check the endpoint and this server's outbound network; the copy is tried again with the next backup.",
	backupcloud.ReasonTooLarge:        "The backup is larger than a cloud copy can be (156 GiB).",
	backupcloud.ReasonIntegrity:       "The cloud copy is damaged or incomplete, or does not match its manifest. Nothing it held may be used.",
	backupcloud.ReasonKeyMismatch:     "This server's master key does not open the cloud copy. Put the master key of the server that made the backup in place first (docs/backup-restore.md, \"Restore on a new server from the cloud\").",
	backupcloud.ReasonFailed:          "The storage service did not accept the operation. Check the destination in Settings, Backups, Cloud copy; the copy is tried again with the next backup.",
	backupcloud.ReasonTooManyObjects:  "There are more objects under the prefix than Tunnex reads (10 000). Give the backups a prefix of their own in Settings, Backups, Cloud copy.",
	backupcloud.ReasonLockUnavailable: "The storage did not accept a locked copy. Turn on Object Lock (S3) or version-level immutability (Azure) for the bucket, and allow s3:PutObjectRetention, or set lock days to 0.",
	backupcloud.ReasonMultipartDenied: "The storage refused a multipart upload. Allow multipart uploads (s3:PutObject with s3:AbortMultipartUpload; storage.multipartUploads.create and .abort on Google Cloud Storage).",
}

func cloudFailure(stderr io.Writer, err error) int {
	reason := backupcloud.ReasonCode(err)
	var field *backupcloud.FieldError
	if errors.As(err, &field) {
		fmt.Fprintf(stderr, "The cloud copy destination is not valid: %s\n", field.Message)
		return exitCloudUsage
	}
	fmt.Fprintf(stderr, "%s\nreason=%s\n", cloudSentences[reason], reason)
	if reason == backupcloud.ReasonKeyMismatch {
		return exitCloudKey
	}
	return exitCloudFailed
}

func cloudUsage(stderr io.Writer) int {
	fmt.Fprint(stderr, "usage: backupctl upload --name NAME --size BYTES < FILE\n"+
		"       backupctl fetch --name NAME [--destination-stdin] > FILE\n"+
		"       backupctl list [--destination-stdin]\n"+
		"       backupctl destination-check [--destination-stdin]\n"+
		"       backupctl destination-id [--destination-stdin]\n"+
		"       backupctl prune < NAMES\n")
	return exitCloudUsage
}

type cloudArgs struct {
	name      string
	size      int64
	hasSize   bool
	fromStdin bool
}

func parseCloudArgs(args []string) (cloudArgs, bool) {
	var a cloudArgs
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--name":
			if i+1 >= len(args) || a.name != "" {
				return a, false
			}
			a.name = args[i+1]
			i++
		case "--size":
			if i+1 >= len(args) || a.hasSize {
				return a, false
			}
			n, err := strconv.ParseInt(args[i+1], 10, 64)
			if err != nil || n < 0 {
				return a, false
			}
			a.size, a.hasSize = n, true
			i++
		case "--destination-stdin":
			if a.fromStdin {
				return a, false
			}
			a.fromStdin = true
		default:
			return a, false
		}
	}
	return a, true
}

// runCloud runs one cloud subcommand and returns its exit code.
func runCloud(ctx context.Context, env cloudEnv, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		return cloudUsage(stderr)
	}
	cmd := args[0]
	a, ok := parseCloudArgs(args[1:])
	if !ok {
		return cloudUsage(stderr)
	}
	switch cmd {
	case "upload":
		// The file is on standard input, so the destination cannot be.
		if !backupcloud.ValidName(a.name) || !a.hasSize || a.fromStdin {
			return cloudUsage(stderr)
		}
	case "fetch":
		if !backupcloud.ValidName(a.name) || a.hasSize {
			return cloudUsage(stderr)
		}
	case "list", "destination-check", "destination-id":
		if a.name != "" || a.hasSize {
			return cloudUsage(stderr)
		}
	case "prune":
		if a.name != "" || a.hasSize || a.fromStdin {
			return cloudUsage(stderr)
		}
	default:
		return cloudUsage(stderr)
	}

	timeout := cloudShortTimeout
	if cmd == "upload" || cmd == "fetch" {
		timeout = cloudTransferTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var dest backupcloud.Destination
	if a.fromStdin {
		d, err := backupcloud.ParseDestination(stdin, backupcloud.AllowInsecureLoopback())
		if err != nil {
			var field *backupcloud.FieldError
			if errors.As(err, &field) {
				fmt.Fprintf(stderr, "The destination file is not valid: %s\n", field.Message)
			} else {
				fmt.Fprintln(stderr, "The destination file could not be read: it must be the JSON document described in docs/backup-restore.md, \"Restore on a new server from the cloud\".")
			}
			return exitCloudUsage
		}
		dest = d
	} else {
		d, have, err := env.load(ctx)
		if err != nil {
			if errors.Is(err, backupcloud.ErrUnreadable) {
				fmt.Fprintln(stderr, "The saved cloud copy destination cannot be opened with this server's master key. Enter it again in Settings, Backups, Cloud copy.\nreason=cloud_failed")
			} else {
				fmt.Fprintln(stderr, "The cloud copy destination could not be read from the database. Check that the database is running and reachable from the API container.\nreason=cloud_failed")
			}
			return exitCloudFailed
		}
		if !have {
			fmt.Fprintln(stderr, "No cloud copy destination is set; nothing was copied.")
			return exitCloudNotConfigured
		}
		dest = d
	}
	defer dest.Clear()
	client, err := backupcloud.NewClient(dest, env.master, backupcloud.AllowInsecureLoopback())
	var field *backupcloud.FieldError
	if err != nil && !a.fromStdin && errors.As(err, &field) {
		// Saved once, refused now (a stricter rule, a changed switch): an
		// operation failure the console can name, not a usage error (F7).
		fmt.Fprintf(stderr, "The saved cloud copy destination is no longer valid: %s Open Settings, Backups, Cloud copy and save it again.\nreason=%s\n", field.Message, backupcloud.ReasonDestinationInvalid)
		return exitCloudFailed
	}
	if err != nil {
		return cloudFailure(stderr, err)
	}

	switch cmd {
	case "upload":
		already, err := client.Upload(ctx, a.name, a.size, stdin)
		if err != nil {
			return cloudFailure(stderr, err)
		}
		if already {
			fmt.Fprintf(stdout, "already %s\n", a.name)
		} else {
			fmt.Fprintf(stdout, "uploaded %s\n", a.name)
		}
	case "fetch":
		w := bufio.NewWriterSize(stdout, 1<<20)
		if err := client.Fetch(ctx, a.name, w); err != nil {
			return cloudFailure(stderr, err)
		}
		if err := w.Flush(); err != nil {
			fmt.Fprintln(stderr, "The fetched backup could not be written.\nreason=cloud_failed")
			return exitCloudFailed
		}
	case "list":
		names, err := client.List(ctx)
		if err != nil {
			return cloudFailure(stderr, err)
		}
		for _, n := range names {
			fmt.Fprintln(stdout, n)
		}
	case "destination-id":
		fmt.Fprintf(stdout, "id=%s\n", backupcloud.DestinationID(dest))
	case "destination-check":
		res, err := client.Check(ctx)
		if err != nil {
			return cloudFailure(stderr, err)
		}
		fmt.Fprintf(stdout, "ok can_delete=%t\n", res.CanDelete)
	case "prune":
		var names []string
		scanner := bufio.NewScanner(io.LimitReader(stdin, 256<<10))
		for scanner.Scan() && len(names) < maxPruneNames {
			if n := strings.TrimSpace(scanner.Text()); backupcloud.IsScheduled(n) {
				names = append(names, n)
			}
		}
		deleted, kept, err := client.Prune(ctx, names)
		for _, n := range deleted {
			fmt.Fprintf(stdout, "deleted=%s\n", n)
		}
		for _, n := range kept {
			fmt.Fprintf(stdout, "kept=%s\n", n)
		}
		if err != nil {
			return cloudFailure(stderr, err)
		}
	}
	return 0
}

// databaseDestination reads the saved destination through the server's own
// database connection.
func databaseDestination(pool *pgxpool.Pool, sealer backupcloud.Sealer) func(context.Context) (backupcloud.Destination, bool, error) {
	return func(ctx context.Context) (backupcloud.Destination, bool, error) {
		return backupcloud.NewService(sqlc.New(pool), sealer, backupcloud.AllowInsecureLoopback()).Load(ctx)
	}
}

// cloudMain is the entry from main: it opens the database only when the
// destination is not given on standard input.
func cloudMain(databaseURL string, master []byte, sealer backupcloud.Sealer, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	ctx := context.Background()
	env := cloudEnv{master: master}
	fromStdin := false
	for _, arg := range args {
		if arg == "--destination-stdin" {
			fromStdin = true
		}
	}
	if fromStdin {
		env.load = func(context.Context) (backupcloud.Destination, bool, error) {
			return backupcloud.Destination{}, false, nil
		}
	} else {
		env.load = func(ctx context.Context) (backupcloud.Destination, bool, error) {
			if strings.TrimSpace(databaseURL) == "" {
				return backupcloud.Destination{}, false, errors.New("no database address")
			}
			open, cancel := context.WithTimeout(ctx, manifestDatabaseTimeout)
			defer cancel()
			pool, err := dbconn.NewPool(open, databaseURL)
			if err != nil {
				return backupcloud.Destination{}, false, err
			}
			defer pool.Close()
			return databaseDestination(pool, sealer)(open)
		}
	}
	return runCloud(ctx, env, args, stdin, stdout, stderr)
}
