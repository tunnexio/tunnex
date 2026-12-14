package dbcheck

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/tunnexio/tunnex/apps/api/internal/dbconn"
)

// BYODB-UX-1 D9, D10. Restore into the configured database, and the emptiness check a move needs, for a
// role that usually cannot create or drop databases and does not own the citext extension (a managed
// provider's administrator role installed it).
//
// Restore is ONE transaction: first every object the current role owns is dropped (tables, views,
// sequences, routines, types; never an extension or anything an extension owns, never another role's
// object, never a privilege granted to the role), then the dump's own statements, without ownership,
// privileges or extension entries. If any statement fails nothing is changed, so a failed restore leaves
// the database as it was and the caller's safety backup can be restored the same way.
//
// The password reaches pg_restore and psql only through PG* environment variables, never argv.
// pg_restore and psql are the server major's own (NativeToolPath), as for pg_dump.

// clearOwnedSQL drops what the current role owns. CASCADE only reaches objects that depend on the role's
// own objects; an extension member is never selected.
const clearOwnedSQL = `DO $tunnex_clear$
DECLARE
  me oid := (SELECT oid FROM pg_roles WHERE rolname = current_user);
  r record;
BEGIN
  FOR r IN
    SELECT c.oid, c.relkind, format('%I.%I', n.nspname, c.relname) AS name
      FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
     WHERE c.relowner = me AND c.relkind IN ('r','p','v','m','f','S')
       AND n.nspname NOT IN ('pg_catalog','information_schema') AND n.nspname NOT LIKE 'pg\_%'
       AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid AND d.deptype = 'e')
     ORDER BY c.relkind = 'S', c.oid
  LOOP
    IF EXISTS (SELECT 1 FROM pg_class WHERE oid = r.oid) THEN
      EXECUTE format('DROP %s IF EXISTS %s CASCADE',
        CASE r.relkind WHEN 'v' THEN 'VIEW' WHEN 'm' THEN 'MATERIALIZED VIEW' WHEN 'f' THEN 'FOREIGN TABLE'
                       WHEN 'S' THEN 'SEQUENCE' ELSE 'TABLE' END, r.name);
    END IF;
  END LOOP;
  FOR r IN
    SELECT p.oid, p.prokind FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
     WHERE p.proowner = me AND n.nspname NOT IN ('pg_catalog','information_schema') AND n.nspname NOT LIKE 'pg\_%'
       AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_proc'::regclass AND d.objid = p.oid AND d.deptype = 'e')
  LOOP
    IF EXISTS (SELECT 1 FROM pg_proc WHERE oid = r.oid) THEN
      EXECUTE format('DROP %s IF EXISTS %s CASCADE', CASE r.prokind WHEN 'a' THEN 'AGGREGATE' ELSE 'ROUTINE' END, r.oid::regprocedure);
    END IF;
  END LOOP;
  FOR r IN
    SELECT t.oid, t.typtype, format('%I.%I', n.nspname, t.typname) AS name
      FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace
     WHERE t.typowner = me AND t.typtype IN ('e','d','r','c')
       AND (t.typtype <> 'c' OR (SELECT relkind FROM pg_class WHERE oid = t.typrelid) = 'c')
       AND n.nspname NOT IN ('pg_catalog','information_schema') AND n.nspname NOT LIKE 'pg\_%'
       AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_type'::regclass AND d.objid = t.oid AND d.deptype = 'e')
  LOOP
    IF EXISTS (SELECT 1 FROM pg_type WHERE oid = r.oid) THEN
      EXECUTE format('DROP %s IF EXISTS %s CASCADE', CASE r.typtype WHEN 'd' THEN 'DOMAIN' ELSE 'TYPE' END, r.name);
    END IF;
  END LOOP;
END
$tunnex_clear$;
`

// ownedRelationsSQL counts relations the current role owns outside system schemas, extension members
// excluded.
const ownedRelationsSQL = `SELECT count(*)::int FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
 WHERE c.relowner = (SELECT oid FROM pg_roles WHERE rolname = current_user) AND c.relkind IN ('r','p','v','m','f','S')
   AND n.nspname NOT IN ('pg_catalog','information_schema') AND n.nspname NOT LIKE 'pg\_%'
   AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid AND d.deptype = 'e')`

// OwnedRelations is how many relations the URL's role owns in its database (an installed citext counts
// for nothing). Errors are redacted.
func OwnedRelations(parent context.Context, raw string, requireTLS bool) (int, error) {
	if err := ValidateURL(raw, requireTLS); err != nil {
		return 0, err
	}
	ctx, cancel := context.WithTimeout(parent, 30*time.Second)
	defer cancel()
	cfg, err := dbconn.ParseConfig(raw)
	if err != nil {
		return 0, errors.New("database_config_invalid")
	}
	cfg.ConnectTimeout = 10 * time.Second
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return 0, errors.New(SafeError(err))
	}
	defer conn.Close(ctx)
	var n int
	if err := conn.QueryRow(ctx, ownedRelationsSQL).Scan(&n); err != nil {
		return 0, errors.New(SafeError(err))
	}
	return n, nil
}

// restoreListFilter drops the archive entries a non-owner cannot replay and that must not be replayed:
// extensions (installed by the database's administrator, and kept) and comments on them.
func restoreListFilter(list []byte) []byte {
	var out bytes.Buffer
	scanner := bufio.NewScanner(bytes.NewReader(list))
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.HasPrefix(line, ";") {
			// "<id>; <catalog oid> <object oid> <TYPE> <schema> <name> <owner>"
			fields := strings.Fields(line)
			if len(fields) >= 4 && fields[3] == "EXTENSION" {
				continue
			}
			if len(fields) >= 6 && fields[3] == "COMMENT" && fields[5] == "EXTENSION" {
				continue
			}
		}
		out.WriteString(line)
		out.WriteByte('\n')
	}
	return out.Bytes()
}

// Restore replaces everything the URL's role owns with the archive at dump, in one transaction.
func Restore(parent context.Context, raw string, requireTLS bool, dump string) error {
	version, err := ServerVersion(parent, raw, requireTLS)
	if err != nil {
		return err
	}
	restoreTool, err := NativeToolPath(version, "pg_restore")
	if err != nil {
		return err
	}
	psql, err := NativeToolPath(version, "psql")
	if err != nil {
		return err
	}
	env, err := DumpEnvironment(raw, os.Environ())
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(parent, 2*time.Hour)
	defer cancel()
	listCmd := exec.CommandContext(ctx, restoreTool, "--list", dump)
	listCmd.Env = env
	list, err := listCmd.Output()
	if err != nil {
		return errors.New("database_restore_archive_invalid: the backup cannot be read as a PostgreSQL archive")
	}
	listFile, err := os.CreateTemp("", "tunnex-restore-list-*")
	if err != nil {
		return errors.New("database_restore_failed: cannot prepare the restore")
	}
	defer os.Remove(listFile.Name())
	if _, err := listFile.Write(restoreListFilter(list)); err != nil {
		listFile.Close()
		return errors.New("database_restore_failed: cannot prepare the restore")
	}
	if err := listFile.Close(); err != nil {
		return errors.New("database_restore_failed: cannot prepare the restore")
	}
	// pg_restore writes the archive as SQL (it connects to nothing); psql runs the clearing and that SQL
	// as one transaction and stops at the first error.
	script := exec.CommandContext(ctx, restoreTool, "--no-owner", "--no-privileges", "--use-list="+listFile.Name(), "--file=-", dump)
	script.Env = env
	sqlOut, err := script.StdoutPipe()
	if err != nil {
		return errors.New("database_restore_failed: cannot prepare the restore")
	}
	var scriptErr bytes.Buffer
	script.Stderr = &scriptErr
	apply := exec.CommandContext(ctx, psql, "--no-psqlrc", "--quiet", "--single-transaction", "--set=ON_ERROR_STOP=1", "--set=VERBOSITY=terse", "--file=-")
	apply.Env = env
	apply.Stdin = io.MultiReader(strings.NewReader(clearOwnedSQL), sqlOut)
	var applyErr bytes.Buffer
	apply.Stdout, apply.Stderr = io.Discard, &applyErr
	if err := script.Start(); err != nil {
		return errors.New("database_restore_failed: cannot start pg_restore")
	}
	runErr := apply.Run()
	if runErr != nil {
		_ = script.Process.Kill()
	}
	scriptWait := script.Wait()
	if runErr != nil {
		return fmt.Errorf("database_restore_failed: nothing was changed%s", restoreFailureDetail(applyErr.Bytes()))
	}
	if scriptWait != nil {
		return errors.New("database_restore_failed: the backup could not be read completely; nothing was changed")
	}
	return nil
}

// restoreFailureDetail keeps only PostgreSQL's ERROR sentence ("relation ... already exists"), never a
// connection line: psql's connection failures name the host, user and database.
func restoreFailureDetail(stderr []byte) string {
	for _, line := range strings.Split(string(stderr), "\n") {
		if strings.Contains(line, "connection to server") {
			continue
		}
		if i := strings.Index(line, "ERROR:"); i >= 0 {
			msg := strings.TrimSpace(line[i+len("ERROR:"):])
			if len(msg) > 200 {
				msg = msg[:200]
			}
			return " (PostgreSQL: " + msg + ")"
		}
	}
	return " (the database refused the restore; check the database role's privileges)"
}
