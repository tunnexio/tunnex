// Command backupctl emits and verifies the control-plane backup manifest (S11 D2).
//
// Two subcommands, matching the runbook in docs/backup-restore.md:
//
//	backupctl manifest   > backup.manifest.json   # take: record WHICH master key this dump is sealed under
//	backupctl verify     < backup.manifest.json   # restore: refuse unless THIS CP holds that key
//
// It loads the master key exactly as the server does, so "the key this tool sees" is by construction the key
// the control plane would use — a verification against a differently-loaded key would prove nothing.
//
// verify EXITS NON-ZERO ON MISMATCH and writes the reason to stderr, so it composes with a restore script:
//
//	backupctl verify < m.json && pg_restore ...
//
// That ordering is the point. The catastrophic outcome is not a failed restore; it is a restore that
// SUCCEEDS under the wrong key, producing a control plane that starts, serves, and cannot read its own agent
// CA — silently orphaning every enrolled gateway.
package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/tunnexio/tunnex/apps/api/internal/dbconn"

	"github.com/tunnexio/tunnex/apps/api/db/sqlc"
	"github.com/tunnexio/tunnex/apps/api/internal/backup"
	"github.com/tunnexio/tunnex/apps/api/internal/backupschedule"
	"github.com/tunnexio/tunnex/apps/api/internal/config"
	"github.com/tunnexio/tunnex/apps/api/internal/crypto"
	"github.com/tunnexio/tunnex/apps/api/internal/secrets"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	cfg := config.Load()
	if os.Args[1] == "beam-proxy-certificate" {
		if err := beamProxyCertificate(context.Background(), cfg, os.Args[2:], os.Stdout); err != nil {
			fatal("%v", err)
		}
		return
	}
	if os.Args[1] == "app-proxy-certificate" {
		if err := appProxyCertificate(context.Background(), cfg, os.Args[2:], os.Stdout); err != nil {
			fatal("%v", err)
		}
		return
	}
	if os.Args[1] == "app-preflight" {
		if err := appPreflight(context.Background(), cfg, os.Args[2:], os.Stdout); err != nil {
			fatal("%v", err)
		}
		return
	}
	if os.Args[1] == "app-restore-begin" {
		if err := appRestoreBegin(cfg, os.Args[2:], os.Stdout); err != nil {
			fatal("%v", err)
		}
		return
	}
	if os.Args[1] == "app-proxy-issue" || os.Args[1] == "app-proxy-revoke" {
		if err := appProxyCredential(context.Background(), cfg, os.Args[1], os.Args[2:], os.Stdout); err != nil {
			fatal("%v", err)
		}
		return
	}
	if os.Args[1] == "schedule" {
		// No master key is needed to read a setting, and the host's timer must
		// not depend on one being loadable.
		if err := writeSchedule(context.Background(), cfg.DatabaseURL, os.Stdout); err != nil {
			fatal("%v", err)
		}
		return
	}
	if os.Args[1] == "restore-test-setting" {
		// BKP-UX-3 D5: like schedule, no master key is needed to read a setting.
		if err := writeRestoreTestSetting(context.Background(), cfg.DatabaseURL, os.Stdout); err != nil {
			fatal("%v", err)
		}
		return
	}
	if os.Args[1] == "app-recovery" {
		if err := appRecovery(context.Background(), cfg, os.Args[2:], os.Stdout); err != nil {
			fatal("%v", err)
		}
		return
	}
	sec, err := secrets.LoadOrInitExt(cfg.SecretsDir, secrets.ExternalSecrets{
		Master:  secrets.ExternalSource{File: cfg.MasterKeyFile, Value: cfg.MasterKey},
		Session: secrets.ExternalSource{File: cfg.SessionSecretFile, Value: cfg.SessionSecret},
	})
	if err != nil {
		fatal("master key: %v\n\nThe key is the separate artifact you were asked to custody; it is never "+
			"contained in a backup.", err)
	}
	sealer, err := crypto.NewSealer(sec.MasterKey)
	if err != nil {
		fatal("sealer: %v", err)
	}

	switch os.Args[1] {
	case "upload", "fetch", "list", "destination-check", "destination-id", "prune":
		// BKP-UX-2: cloud copies of verified backups, encrypted with a key
		// derived from the master key (internal/backupcloud).
		os.Exit(cloudMain(cfg.DatabaseURL, sec.MasterKey, sealer, os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
	case "manifest":
		if err := writeManifest(context.Background(), cfg.DatabaseURL, sealer, noteFromArgs(), os.Getenv("TUNNEX_BACKUP_DUMP_SHA256"), os.Stdout); err != nil {
			fatal("%v", err)
		}
	case "verify":
		m, err := backup.Read(os.Stdin)
		if err != nil {
			// Name the FIX, not only the condition (S11 walk WF-S11-3). The bare `read manifest: EOF` this
			// used to print is accurate and useless: it says what failed, not what to type. An operator meets
			// it mid-restore, which is the worst moment to be guessing at argument syntax — the manifest
			// arrives on STDIN, and forgetting the redirect is the overwhelmingly likely cause.
			fatal("%v\n\nThe manifest is read from STDIN — redirect it in:\n"+
				"    backupctl verify < backup.manifest.json\n"+
				"(in a container: docker compose exec -T api backupctl verify < backup.manifest.json)", err)
		}
		if err := backup.Verify(m, sealer); err != nil {
			// Loud, actionable, and non-zero — so `verify && pg_restore` cannot proceed.
			fmt.Fprintf(os.Stderr, "REFUSING TO RESTORE\n\n%v\n", err)
			if errors.Is(err, backup.ErrKeyMismatch) {
				os.Exit(2) // distinct code: "wrong key", not "malformed input"
			}
			os.Exit(1)
		}
		if err := validateBackupSchemaVersion(m.SchemaVersion); err != nil {
			fatal("REFUSING TO RESTORE\n\n%v", err)
		}
		if expectedDump, err := verifyDumpArg(os.Args[2:]); err != nil {
			fatal("%v", err)
		} else if expectedDump != "" {
			if err := backup.VerifyDumpSHA256(m, expectedDump); err != nil {
				fatal("REFUSING TO USE BACKUP\n\n%v", err)
			}
		}
		fmt.Fprintf(os.Stdout, "ok: this control plane holds the master key this backup was sealed under "+
			"(fingerprint %s, taken %s, schema version %d)\n",
			m.MasterKeyFingerprint, m.TakenAt.Format("2006-01-02 15:04:05 UTC"), m.SchemaVersion)
	default:
		usage()
	}
}

// A manifest that cannot name the schema it was taken at is refused when it is
// taken (BKP-UX-1 D5), not later at restore time. The sentences are fixed: a
// driver error can carry the database address.
var (
	errManifestDatabaseUnreadable = errors.New("NO MANIFEST WRITTEN\n\nbackupctl could not read the database, so it cannot record the schema version " +
		"this backup was taken at. Check that the database is running and reachable from the API container, then take the backup again.")
	errManifestSchemaDirty = errors.New("NO MANIFEST WRITTEN\n\nThe database schema is marked dirty: a migration did not finish. " +
		"A backup taken now could not be restored safely. Let the control plane finish or repair its migration, then take the backup again.")
)

var errScheduleUnreadable = errors.New("backupctl could not read the backup schedule from the database. " +
	"Check that the database is running and reachable from the API container.")

// writeSchedule prints the deployment's scheduled-backup setting for the
// host's daily run (BKP-UX-1 D9): exactly `schedule=<value>` and `keep=<n>`.
// On refusal nothing is written to out, and the host takes the backup.
func writeSchedule(ctx context.Context, databaseURL string, out io.Writer) error {
	if strings.TrimSpace(databaseURL) == "" {
		return errScheduleUnreadable
	}
	ctx, cancel := context.WithTimeout(ctx, manifestDatabaseTimeout)
	defer cancel()
	pool, err := dbconn.NewPool(ctx, databaseURL)
	if err != nil {
		return errScheduleUnreadable
	}
	defer pool.Close()
	setting, err := backupschedule.Read(ctx, sqlc.New(pool))
	if err != nil {
		return errScheduleUnreadable
	}
	if _, err := fmt.Fprintf(out, "schedule=%s\nkeep=%d\n", setting.Schedule, setting.Keep); err != nil {
		return fmt.Errorf("write schedule: %w", err)
	}
	return nil
}

const manifestDatabaseTimeout = 30 * time.Second

// writeManifest writes the manifest only after the schema version was read
// from a clean database. On refusal nothing is written to out.
func writeManifest(ctx context.Context, databaseURL string, sealer backup.Fingerprinter, note, dumpSHA256 string, out io.Writer) error {
	version, err := schemaVersion(ctx, databaseURL)
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	if err := backup.NewManifestWithDump(sealer, version, note, dumpSHA256).Write(&buf); err != nil {
		return fmt.Errorf("write manifest: %w", err)
	}
	if _, err := out.Write(buf.Bytes()); err != nil {
		return fmt.Errorf("write manifest: %w", err)
	}
	return nil
}

// schemaVersion reads the applied migration version. It never reports a
// version it did not read: an unreachable database, a missing or empty
// schema_migrations and a dirty schema are refusals.
func schemaVersion(ctx context.Context, databaseURL string) (int64, error) {
	if strings.TrimSpace(databaseURL) == "" {
		return 0, errManifestDatabaseUnreadable
	}
	ctx, cancel := context.WithTimeout(ctx, manifestDatabaseTimeout)
	defer cancel()
	pool, err := dbconn.NewPool(ctx, databaseURL)
	if err != nil {
		return 0, errManifestDatabaseUnreadable
	}
	defer pool.Close()
	var v int64
	var dirty bool
	if err := pool.QueryRow(ctx, "SELECT version, dirty FROM schema_migrations LIMIT 1").Scan(&v, &dirty); err != nil {
		return 0, errManifestDatabaseUnreadable
	}
	if dirty {
		return 0, errManifestSchemaDirty
	}
	if v <= 0 {
		return 0, errManifestDatabaseUnreadable
	}
	return v, nil
}

func noteFromArgs() string {
	if len(os.Args) > 2 {
		return os.Args[2]
	}
	return ""
}

func verifyDumpArg(args []string) (string, error) {
	if len(args) == 0 {
		return "", nil
	}
	if len(args) == 2 && args[0] == "--dump-sha256" {
		return args[1], nil
	}
	return "", errors.New("usage: backupctl verify [--dump-sha256 SHA256]")
}

func usage() {
	fmt.Fprint(os.Stderr, `tunnex backupctl — backup manifest tooling

  backupctl manifest [note]  > backup.manifest.json
  backupctl verify [--dump-sha256 SHA256] < backup.manifest.json
  backupctl schedule
  backupctl upload --name NAME --size BYTES < FILE
  backupctl fetch --name NAME [--destination-stdin] > FILE
  backupctl list [--destination-stdin]
  backupctl destination-check [--destination-stdin]
  backupctl destination-id [--destination-stdin]
  backupctl prune < NAMES
  backupctl restore-test-setting
  backupctl app-preflight
  backupctl app-restore-begin --barrier ABSOLUTE_PATH
  backupctl app-recovery --barrier ABSOLUTE_PATH --barrier-id UUID --operator NAME
  backupctl app-proxy-issue --name NAME --output ABSOLUTE_PRIVATE_FILE [--purpose app-access|local-sharing]
  backupctl app-proxy-certificate --output-dir ABSOLUTE_NEW_PRIVATE_DIRECTORY
  backupctl beam-proxy-certificate --output-dir ABSOLUTE_NEW_PRIVATE_DIRECTORY
  backupctl app-proxy-revoke --id UUID --expected-version VERSION

The manifest records a KEYED FINGERPRINT of the master key — never the key. Run verify BEFORE
pg_restore: a restore under the wrong key produces a control plane that cannot read its own agent CA.
`)
	os.Exit(64)
}

func fatal(format string, a ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", a...)
	os.Exit(1)
}
