package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/tunnexio/tunnex/apps/api/internal/dbcheck"
)

// The database modes (BYODB-UX-1 D3, D9, D10). install.sh and upgrade.sh call these inside the API image,
// so the checks and the PostgreSQL client tools are the release's own. Exit codes: 0 passed (a warning
// still passes), 1 refused or failed, 2 usage. --database-empty-check: 0 empty, 1 not empty, 2 could not
// check (a redacted connection or permission code). No output ever contains the database password, user name
// or URL.

const (
	exitOK      = 0
	exitRefused = 1
	exitUsage   = 2
	// exitUnknown: the empty check could not be made (same value as usage; the caller treats both as
	// "could not check").
	exitUnknown = 2
)

const databaseUsage = `usage:
  preflight                                upgrade preflight (no flags)
  preflight --database-only                connection, TLS, version and migration privileges
  preflight --database-check [--json]      the full database check: also connection pooling and headroom
  preflight --database-dump                write a custom-format dump to stdout
  preflight --database-verify-archive      list the archive on stdin (offline)
  preflight --database-restore [FILE|-]    replace the role's objects with the archive (stdin by default)
  preflight --database-empty-check [--json] exit 0 empty, 1 not empty, 2 could not check
  preflight --database-identity [--json]   schema version and installation id; exit 0, 2 could not check`

type databaseEnv struct {
	url        string
	requireTLS bool
	stdin      io.Reader
	stdout     io.Writer
	stderr     io.Writer
}

// isDatabaseMode reports whether args select a database mode.
func isDatabaseMode(args []string) bool {
	return len(args) > 0 && strings.HasPrefix(args[0], "--database-")
}

func runDatabase(ctx context.Context, args []string, env databaseEnv) int {
	mode, rest := args[0], args[1:]
	jsonOut := false
	switch mode {
	case "--database-check", "--database-empty-check", "--database-identity":
		switch {
		case len(rest) == 0:
		case len(rest) == 1 && rest[0] == "--json":
			jsonOut = true
		default:
			return usage(env)
		}
	case "--database-restore":
		if len(rest) > 1 {
			return usage(env)
		}
	case "--database-only", "--database-dump", "--database-verify-archive":
		if len(rest) != 0 {
			return usage(env)
		}
	default:
		return usage(env)
	}
	switch mode {
	case "--database-only":
		if err := dbcheck.Run(ctx, env.url, env.requireTLS, true); err != nil {
			fmt.Fprintln(env.stderr, err)
			return exitRefused
		}
		fmt.Fprintln(env.stdout, "Database preflight passed: connectivity, TLS/authentication, supported writable PostgreSQL (16-18) and migration prerequisites")
		return exitOK
	case "--database-check":
		return databaseCheck(ctx, env, jsonOut)
	case "--database-empty-check":
		return databaseEmptyCheck(ctx, env, jsonOut)
	case "--database-identity":
		return databaseIdentity(ctx, env, jsonOut)
	case "--database-restore":
		path := "-"
		if len(rest) == 1 {
			path = rest[0]
		}
		return databaseRestore(ctx, env, path)
	default:
		return databaseDump(ctx, env, mode == "--database-verify-archive")
	}
}

func usage(env databaseEnv) int {
	fmt.Fprintln(env.stderr, databaseUsage)
	return exitUsage
}

func databaseCheck(ctx context.Context, env databaseEnv, jsonOut bool) int {
	report := dbcheck.Inspect(ctx, env.url, env.requireTLS)
	code := exitOK
	if !report.OK {
		code = exitRefused
	}
	if jsonOut {
		enc := json.NewEncoder(env.stdout)
		if err := enc.Encode(report); err != nil {
			return exitRefused
		}
		return code
	}
	warned := false
	fmt.Fprintln(env.stdout, "Tunnex database check")
	for _, c := range report.Checks {
		mark := "ok  "
		switch c.Status {
		case dbcheck.StatusFail:
			mark = "FAIL"
		case dbcheck.StatusWarn:
			mark = "WARN"
			warned = true
		}
		fmt.Fprintf(env.stdout, "  [%s] %-31s %s\n", mark, c.Name, c.Detail)
		if c.Fix != "" {
			fmt.Fprintf(env.stdout, "         Fix: %s\n", c.Fix)
		}
	}
	switch {
	case !report.OK:
		fmt.Fprintln(env.stdout, "\nREFUSING: the database is not ready for Tunnex. Nothing was changed.")
	case warned:
		fmt.Fprintln(env.stdout, "\nDatabase check passed with warnings. Nothing was changed.")
	default:
		fmt.Fprintln(env.stdout, "\nDatabase check passed. Nothing was changed.")
	}
	return code
}

func databaseEmptyCheck(ctx context.Context, env databaseEnv, jsonOut bool) int {
	owned, err := dbcheck.OwnedRelations(ctx, env.url, env.requireTLS)
	type result struct {
		Empty             bool                       `json:"empty"`
		OwnedRelations    int                        `json:"owned_relations"`
		ForeignDependents []dbcheck.ForeignDependent `json:"foreign_dependents"`
		Error             string                     `json:"error,omitempty"`
	}
	r := result{Empty: err == nil && owned == 0, OwnedRelations: owned, ForeignDependents: []dbcheck.ForeignDependent{}}
	message := "The database is empty: the database role owns no tables, views or sequences."
	if err == nil && owned > 0 {
		// A restore over this database refuses while other roles' objects depend on Tunnex objects.
		var dependents []dbcheck.ForeignDependent
		if dependents, err = dbcheck.ForeignDependents(ctx, env.url, env.requireTLS); err == nil && dependents != nil {
			r.ForeignDependents = dependents
		}
	}
	switch {
	case err != nil:
		r.Empty = false
		r.Error = err.Error()
		message = err.Error()
	case owned > 0:
		message = fmt.Sprintf("database_not_empty: the database role already owns %d tables, views or sequences; move into an empty database", owned)
		if n := len(r.ForeignDependents); n > 0 {
			message += fmt.Sprintf(". %d object(s) owned by other database roles depend on them (for example %s, owned by %s); a restore refuses until they are removed",
				n, r.ForeignDependents[0].Object, r.ForeignDependents[0].Owner)
		}
		r.Error = message
	}
	if jsonOut {
		_ = json.NewEncoder(env.stdout).Encode(r)
	} else if r.Empty {
		fmt.Fprintln(env.stdout, message)
	} else {
		fmt.Fprintln(env.stderr, message)
	}
	switch {
	case r.Empty:
		return exitOK
	case err != nil:
		return exitUnknown
	}
	return exitRefused
}

func databaseIdentity(ctx context.Context, env databaseEnv, jsonOut bool) int {
	id, err := dbcheck.ReadIdentity(ctx, env.url, env.requireTLS)
	if err != nil {
		if jsonOut {
			_ = json.NewEncoder(env.stdout).Encode(map[string]string{"error": err.Error()})
		} else {
			fmt.Fprintln(env.stderr, err)
		}
		return exitUnknown
	}
	if jsonOut {
		if json.NewEncoder(env.stdout).Encode(id) != nil {
			return exitUnknown
		}
		return exitOK
	}
	switch {
	case id.Empty:
		fmt.Fprintln(env.stdout, "Database identity: empty (the database role owns no tables).")
	default:
		installation := id.InstallationID
		if installation == "" {
			installation = "none recorded"
		}
		fmt.Fprintf(env.stdout, "Database identity: schema version %d, installation id %s\n", id.SchemaVersion, installation)
	}
	return exitOK
}

func databaseRestore(ctx context.Context, env databaseEnv, path string) int {
	if path == "-" {
		spooled, err := os.CreateTemp("", "tunnex-restore-*.dump")
		if err != nil {
			fmt.Fprintln(env.stderr, "database_restore_failed: cannot store the archive temporarily")
			return exitRefused
		}
		defer os.Remove(spooled.Name())
		_, copyErr := io.Copy(spooled, env.stdin)
		closeErr := spooled.Close()
		if copyErr != nil || closeErr != nil {
			fmt.Fprintln(env.stderr, "database_restore_failed: cannot store the archive temporarily")
			return exitRefused
		}
		path = spooled.Name()
	}
	if err := dbcheck.Restore(ctx, env.url, env.requireTLS, path); err != nil {
		fmt.Fprintln(env.stderr, err)
		return exitRefused
	}
	fmt.Fprintln(env.stdout, "Database restored: everything the database role owned was replaced with the backup, in one transaction.")
	return exitOK
}

func databaseDump(ctx context.Context, env databaseEnv, verify bool) int {
	// Never place the DSN in argv or forward pg_dump stderr (server text may contain secrets).
	var tool string
	var err error
	args := []string{"--format=custom", "--no-owner"}
	if verify {
		// Offline listing: newest reader understands all supported archive formats.
		tool, err = dbcheck.NativeToolPath(180000, "pg_restore")
		args = []string{"--list"}
	} else {
		tool, err = dbcheck.DumpTool(ctx, env.url, env.requireTLS)
	}
	if err != nil {
		fmt.Fprintln(env.stderr, err)
		return exitRefused
	}
	backupCtx, stop := context.WithTimeout(context.Background(), 30*time.Minute)
	defer stop()
	cmd := exec.CommandContext(backupCtx, tool, args...)
	cmd.Env, err = dbcheck.DumpEnvironment(env.url, os.Environ())
	if err != nil {
		fmt.Fprintln(env.stderr, err)
		return exitRefused
	}
	cmd.Stdin, cmd.Stdout = env.stdin, env.stdout
	if err := cmd.Run(); err != nil {
		fmt.Fprintln(env.stderr, "database_backup_failed: check database permissions, connection and PostgreSQL client compatibility")
		return exitRefused
	}
	return exitOK
}
