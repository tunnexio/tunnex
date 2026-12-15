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

// foreignDependentsQuery lists objects owned by OTHER roles that depend on an object the current role owns
// (for example a reporting role's view on a Tunnex table, a foreign key or trigger on another role's
// table). Clearing would have to CASCADE into them, so the restore refuses instead (BYODB-UX-1 D9).
const foreignDependentsQuery = `WITH tunnex_me AS (SELECT oid FROM pg_roles WHERE rolname = current_user),
owned AS (
  SELECT 'pg_class'::regclass AS classid, c.oid FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace, tunnex_me
   WHERE c.relowner = tunnex_me.oid AND n.nspname NOT IN ('pg_catalog','information_schema') AND n.nspname NOT LIKE 'pg\_%'
  UNION ALL
  SELECT 'pg_proc'::regclass, p.oid FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace, tunnex_me
   WHERE p.proowner = tunnex_me.oid AND n.nspname NOT IN ('pg_catalog','information_schema') AND n.nspname NOT LIKE 'pg\_%'
  UNION ALL
  SELECT 'pg_type'::regclass, t.oid FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace, tunnex_me
   WHERE t.typowner = tunnex_me.oid AND n.nspname NOT IN ('pg_catalog','information_schema') AND n.nspname NOT LIKE 'pg\_%'
),
dependents AS (
  SELECT DISTINCT d.classid, d.objid FROM pg_depend d JOIN owned o ON d.refclassid = o.classid AND d.refobjid = o.oid
   WHERE d.deptype IN ('n','a')
),
owners AS (
  SELECT dep.classid, dep.objid, CASE dep.classid
    WHEN 'pg_class'::regclass THEN (SELECT relowner FROM pg_class WHERE oid = dep.objid)
    WHEN 'pg_proc'::regclass THEN (SELECT proowner FROM pg_proc WHERE oid = dep.objid)
    WHEN 'pg_type'::regclass THEN (SELECT typowner FROM pg_type WHERE oid = dep.objid)
    WHEN 'pg_rewrite'::regclass THEN (SELECT c.relowner FROM pg_rewrite rw JOIN pg_class c ON c.oid = rw.ev_class WHERE rw.oid = dep.objid)
    WHEN 'pg_trigger'::regclass THEN (SELECT c.relowner FROM pg_trigger g JOIN pg_class c ON c.oid = g.tgrelid WHERE g.oid = dep.objid)
    WHEN 'pg_constraint'::regclass THEN (SELECT coalesce(c.relowner, t.typowner) FROM pg_constraint k
        LEFT JOIN pg_class c ON c.oid = k.conrelid LEFT JOIN pg_type t ON t.oid = k.contypid WHERE k.oid = dep.objid)
    WHEN 'pg_attrdef'::regclass THEN (SELECT c.relowner FROM pg_attrdef a JOIN pg_class c ON c.oid = a.adrelid WHERE a.oid = dep.objid)
    WHEN 'pg_policy'::regclass THEN (SELECT c.relowner FROM pg_policy p JOIN pg_class c ON c.oid = p.polrelid WHERE p.oid = dep.objid)
  END AS owner
  FROM dependents dep
)
SELECT pg_describe_object(o.classid, o.objid, 0) AS object, pg_get_userbyid(o.owner) AS owner
  FROM owners o, tunnex_me
 WHERE o.owner IS NOT NULL AND o.owner <> tunnex_me.oid
   AND NOT EXISTS (SELECT 1 FROM pg_depend e WHERE e.classid = o.classid AND e.objid = o.objid AND e.deptype = 'e')
 ORDER BY 1`

// clearOwnedSQL drops what the current role owns. It first refuses when another role's object depends on
// one of them, so CASCADE only ever reaches the role's own objects; an extension member is never selected.
var clearOwnedSQL = `DO $tunnex_clear$
DECLARE
  me oid := (SELECT oid FROM pg_roles WHERE rolname = current_user);
  r record;
BEGIN
  IF EXISTS (` + foreignDependentsQuery + `) THEN
    RAISE EXCEPTION 'tunnex_foreign_dependents: objects owned by other database roles depend on Tunnex objects; remove them first (preflight --database-empty-check --json lists them)';
  END IF;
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

// ForeignDependent is another role's object that depends on an object the URL's role owns.
type ForeignDependent struct {
	Object string `json:"object"`
	Owner  string `json:"owner"`
}

// ForeignDependents lists them (at most 50). A restore refuses while any exist. Errors are redacted.
func ForeignDependents(parent context.Context, raw string, requireTLS bool) ([]ForeignDependent, error) {
	if err := ValidateURL(raw, requireTLS); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(parent, 30*time.Second)
	defer cancel()
	cfg, err := dbconn.ParseConfig(raw)
	if err != nil {
		return nil, errors.New("database_config_invalid")
	}
	cfg.ConnectTimeout = 10 * time.Second
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return nil, errors.New(SafeError(err))
	}
	defer conn.Close(ctx)
	rows, err := conn.Query(ctx, foreignDependentsQuery+" LIMIT 50")
	if err != nil {
		return nil, errors.New(SafeError(err))
	}
	defer rows.Close()
	var out []ForeignDependent
	for rows.Next() {
		var d ForeignDependent
		if err := rows.Scan(&d.Object, &d.Owner); err != nil {
			return nil, errors.New(SafeError(err))
		}
		out = append(out, d)
	}
	if err := rows.Err(); err != nil {
		return nil, errors.New(SafeError(err))
	}
	return out, nil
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
	dependents, err := ForeignDependents(parent, raw, requireTLS)
	if err != nil {
		return err
	}
	if len(dependents) > 0 {
		return fmt.Errorf("database_restore_refused: %d object(s) owned by other database roles depend on Tunnex objects (for example %s, owned by %s); remove them first. Nothing was changed",
			len(dependents), dependents[0].Object, dependents[0].Owner)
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
	// pg_restore writes the archive as SQL (it connects to nothing) into a private temporary file, and
	// only a complete script, from a pg_restore that exited cleanly, reaches the database. psql must never
	// read a stream that can end early: it takes end of input as the end of the script (even inside COPY)
	// and would commit what it had.
	spool, err := os.CreateTemp("", "tunnex-restore-sql-*")
	if err != nil {
		return errors.New("database_restore_failed: cannot prepare the restore")
	}
	defer os.Remove(spool.Name())
	script := exec.CommandContext(ctx, restoreTool, "--no-owner", "--no-privileges", "--use-list="+listFile.Name(), "--file=-", dump)
	script.Env = env
	script.Stdout, script.Stderr = spool, io.Discard
	scriptErr := script.Run()
	closeErr := spool.Close()
	if scriptErr != nil {
		return errors.New("database_restore_archive_invalid: the backup could not be read completely; nothing was changed")
	}
	if closeErr != nil {
		return errors.New("database_restore_failed: cannot prepare the restore; nothing was changed")
	}
	// One explicit transaction. COMMIT is written only after the whole script was handed to psql; if
	// anything ends early, psql reaches end of input inside the open transaction and the server rolls it
	// back. ON_ERROR_STOP stops at the first failing statement, before COMMIT.
	reader, writer := io.Pipe()
	committed := make(chan bool, 1)
	go func() {
		ok := false
		defer func() { committed <- ok }()
		if _, err := io.WriteString(writer, "BEGIN;\n"+clearOwnedSQL); err != nil {
			writer.CloseWithError(err)
			return
		}
		in, err := os.Open(spool.Name())
		if err != nil {
			writer.CloseWithError(err)
			return
		}
		defer in.Close()
		if _, err := io.Copy(writer, in); err != nil {
			writer.CloseWithError(err)
			return
		}
		if _, err := io.WriteString(writer, "\nCOMMIT;\n"); err != nil {
			writer.CloseWithError(err)
			return
		}
		ok = true
		writer.Close()
	}()
	apply := exec.CommandContext(ctx, psql, "--no-psqlrc", "--quiet", "--set=ON_ERROR_STOP=1", "--set=VERBOSITY=terse", "--file=-")
	apply.Env = env
	apply.Stdin = reader
	var applyErr bytes.Buffer
	apply.Stdout, apply.Stderr = io.Discard, &applyErr
	runErr := apply.Run()
	reader.Close()
	sentCommit := <-committed
	if runErr != nil || !sentCommit {
		return fmt.Errorf("database_restore_failed: nothing was changed%s", restoreFailureDetail(applyErr.Bytes()))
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

// Identity is which installation a database belongs to (BYODB-UX-1 D8, D10): a rotation or a move
// compares it before switching. Empty means the URL's role owns no relations.
type Identity struct {
	Empty          bool   `json:"empty"`
	SchemaVersion  int64  `json:"schema_version"`
	InstallationID string `json:"installation_id"`
	// ServerVersionNum is the server's server_version_num (170012 for 17.12): a dump restores into the
	// same or a newer major version only (--move-database --back).
	ServerVersionNum int `json:"server_version_num"`
}

// ReadIdentity reads the latest applied migration and the installation id (migration 0265). Errors are
// redacted.
func ReadIdentity(parent context.Context, raw string, requireTLS bool) (Identity, error) {
	if err := ValidateURL(raw, requireTLS); err != nil {
		return Identity{}, err
	}
	ctx, cancel := context.WithTimeout(parent, 30*time.Second)
	defer cancel()
	cfg, err := dbconn.ParseConfig(raw)
	if err != nil {
		return Identity{}, errors.New("database_config_invalid")
	}
	cfg.ConnectTimeout = 10 * time.Second
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return Identity{}, errors.New(SafeError(err))
	}
	defer conn.Close(ctx)
	var owned, serverVersion int
	var hasMigrations, hasSettings bool
	if err := conn.QueryRow(ctx, `SELECT (`+ownedRelationsSQL+`), to_regclass('public.schema_migrations') IS NOT NULL,
		to_regclass('public.system_settings') IS NOT NULL, current_setting('server_version_num')::int`).Scan(&owned, &hasMigrations, &hasSettings, &serverVersion); err != nil {
		return Identity{}, errors.New(SafeError(err))
	}
	id := Identity{Empty: owned == 0, ServerVersionNum: serverVersion}
	if hasMigrations {
		if err := conn.QueryRow(ctx, "SELECT coalesce(max(version), 0) FROM public.schema_migrations").Scan(&id.SchemaVersion); err != nil {
			return Identity{}, errors.New(SafeError(err))
		}
	}
	if hasSettings {
		err := conn.QueryRow(ctx, "SELECT value FROM public.system_settings WHERE key = 'installation_id'").Scan(&id.InstallationID)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return Identity{}, errors.New(SafeError(err))
		}
	}
	return id, nil
}
