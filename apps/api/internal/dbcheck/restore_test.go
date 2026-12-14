package dbcheck

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/tunnexio/tunnex/apps/api/db"
)

func TestRestoreListFilterKeepsExtensionsOut(t *testing.T) {
	list := []byte(`;
; Archive created at 2026-12-15
;
3; 3079 16385 EXTENSION - citext
4235; 0 0 COMMENT - EXTENSION citext
215; 1259 16390 TABLE public t1 tunnex
216; 1255 16400 FUNCTION public f1() tunnex
4236; 0 16390 TABLE DATA public t1 tunnex
`)
	got := string(restoreListFilter(list))
	if strings.Contains(got, "EXTENSION") || !strings.Contains(got, "TABLE public t1") || !strings.Contains(got, "TABLE DATA public t1") ||
		!strings.Contains(got, "FUNCTION public f1") || !strings.HasPrefix(got, ";") {
		t.Fatalf("%s", got)
	}
}

func TestRestoreFailureDetailNeverNamesTheConnection(t *testing.T) {
	if got := restoreFailureDetail([]byte(`psql: error: connection to server at "db.internal" (10.0.0.5), port 5432 failed: ERROR: password authentication failed for user "secret_user"`)); strings.Contains(got, "secret") || strings.Contains(got, "db.internal") {
		t.Fatalf("%q", got)
	}
	if got := restoreFailureDetail([]byte(`psql:<stdin>:120: ERROR:  relation "t1" already exists`)); !strings.Contains(got, `relation "t1" already exists`) {
		t.Fatalf("%q", got)
	}
}

// BYODB-UX-1 D9, D10 against a real server with the image's own client tools, as a managed provider sets
// it up: a non-superuser role that owns neither the database's public schema nor citext, and was granted
// CREATE on public by the administrator. The restore keeps citext and the grant, replaces the role's
// objects, and changes nothing when it fails.
func TestRestoreAndEmptyCheckAsAManagedRole(t *testing.T) {
	admin := os.Getenv("TUNNEX_TEST_DATABASE_URL")
	if admin == "" {
		t.Skip("requires a PostgreSQL test server")
	}
	ctx := context.Background()
	version, err := ServerVersion(ctx, admin, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range []string{"pg_dump", "pg_restore", "psql"} {
		path, _ := NativeToolPath(version, tool)
		if _, err := os.Stat(path); err != nil {
			t.Skipf("requires the PostgreSQL %d client tools at %s", version/10000, filepath.Dir(path))
		}
	}
	adminConn, err := pgx.Connect(ctx, admin)
	if err != nil {
		t.Fatal(err)
	}
	defer adminConn.Close(ctx)
	var super bool
	if err := adminConn.QueryRow(ctx, "SELECT rolsuper FROM pg_roles WHERE rolname = current_user").Scan(&super); err != nil || !super {
		t.Skip("requires a superuser test connection to set up a managed-style role")
	}
	var raw [6]byte
	_, _ = rand.Read(raw[:])
	suffix := hex.EncodeToString(raw[:])
	dbName, role, password := "byodb_restore_"+suffix, "byodb_role_"+suffix, "pw_"+suffix
	exec1 := func(conn *pgx.Conn, sql string) {
		t.Helper()
		if _, err := conn.Exec(ctx, sql); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	exec1(adminConn, "CREATE ROLE "+role+" LOGIN PASSWORD '"+password+"'")
	exec1(adminConn, "CREATE DATABASE "+dbName)
	t.Cleanup(func() {
		_, _ = adminConn.Exec(context.Background(), "DROP DATABASE IF EXISTS "+dbName+" WITH (FORCE)")
		_, _ = adminConn.Exec(context.Background(), "DROP ROLE IF EXISTS "+role)
	})
	adminURL, _ := url.Parse(admin)
	adminURL.Path = "/" + dbName
	dbAdmin, err := pgx.Connect(ctx, adminURL.String())
	if err != nil {
		t.Fatal(err)
	}
	defer dbAdmin.Close(ctx)
	exec1(dbAdmin, "CREATE EXTENSION citext")
	exec1(dbAdmin, "GRANT CREATE, USAGE ON SCHEMA public TO "+role)
	roleURL := *adminURL
	roleURL.User = url.UserPassword(role, password)
	asRole, err := pgx.Connect(ctx, roleURL.String())
	if err != nil {
		t.Fatal(err)
	}
	defer asRole.Close(ctx)

	if n, err := OwnedRelations(ctx, roleURL.String(), false); err != nil || n != 0 {
		t.Fatalf("empty database: %d %v", n, err)
	}
	exec1(asRole, "CREATE TABLE t1 (id serial PRIMARY KEY, name citext NOT NULL)")
	exec1(asRole, "CREATE FUNCTION f1() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN RETURN NEW; END$$")
	exec1(asRole, "CREATE TRIGGER t1_f1 BEFORE INSERT ON t1 FOR EACH ROW EXECUTE FUNCTION f1()")
	exec1(asRole, "INSERT INTO t1 (name) VALUES ('Alice')")
	if n, err := OwnedRelations(ctx, roleURL.String(), false); err != nil || n != 2 {
		t.Fatalf("owned relations = %d %v, want table and sequence", n, err)
	}

	dumpTool, _ := NativeToolPath(version, "pg_dump")
	dump := filepath.Join(t.TempDir(), "backup.dump")
	out, err := os.Create(dump)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(dumpTool, "--format=custom", "--no-owner")
	cmd.Env, err = DumpEnvironment(roleURL.String(), os.Environ())
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stdout = out
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	out.Close()

	// The database moves on after the backup.
	exec1(asRole, "INSERT INTO t1 (name) VALUES ('Bob')")
	exec1(asRole, "CREATE TABLE stale (id int)")

	if err := Restore(ctx, roleURL.String(), false, dump); err != nil {
		t.Fatal(err)
	}
	var names string
	if err := asRole.QueryRow(ctx, "SELECT string_agg(name::text, ',' ORDER BY id) FROM t1").Scan(&names); err != nil || names != "Alice" {
		t.Fatalf("restored rows %q %v", names, err)
	}
	var stale, citextKept, grantKept, triggerKept bool
	if err := asRole.QueryRow(ctx, `SELECT to_regclass('public.stale') IS NOT NULL,
		EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'citext' AND extowner <> (SELECT oid FROM pg_roles WHERE rolname = current_user)),
		has_schema_privilege(current_user, 'public', 'CREATE'),
		EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = 't1_f1')`).Scan(&stale, &citextKept, &grantKept, &triggerKept); err != nil {
		t.Fatal(err)
	}
	if stale || !citextKept || !grantKept || !triggerKept {
		t.Fatalf("stale=%v citext kept=%v grant kept=%v trigger kept=%v", stale, citextKept, grantKept, triggerKept)
	}

	// A restore that fails part-way changes nothing: another role's table blocks one CREATE.
	exec1(asRole, "CREATE TABLE stale (id int)")
	exec1(asRole, "ALTER TABLE t1 RENAME TO t1_renamed")
	exec1(dbAdmin, "CREATE TABLE public.t1 (blocker int)")
	err = Restore(ctx, roleURL.String(), false, dump)
	if err == nil || !strings.HasPrefix(err.Error(), "database_restore_failed: nothing was changed") || strings.Contains(err.Error(), password) || strings.Contains(err.Error(), role) {
		t.Fatalf("failing restore: %v", err)
	}
	var staleAfter, renamedAfter bool
	if err := asRole.QueryRow(ctx, "SELECT to_regclass('public.stale') IS NOT NULL, to_regclass('public.t1_renamed') IS NOT NULL").Scan(&staleAfter, &renamedAfter); err != nil || !staleAfter || !renamedAfter {
		t.Fatalf("a failed restore changed the database: stale=%v renamed=%v %v", staleAfter, renamedAfter, err)
	}

	// The real schema: a role migrated by Tunnex, backed up, moved on, and restored onto itself.
	exec1(dbAdmin, "DROP TABLE public.t1")
	exec1(asRole, "DROP TABLE t1_renamed, stale CASCADE")
	if err := db.Up(roleURL.String()); err != nil {
		t.Fatalf("migrate as the managed role: %v", err)
	}
	full := filepath.Join(t.TempDir(), "full.dump")
	out, err = os.Create(full)
	if err != nil {
		t.Fatal(err)
	}
	cmd = exec.Command(dumpTool, "--format=custom", "--no-owner")
	cmd.Env, _ = DumpEnvironment(roleURL.String(), os.Environ())
	cmd.Stdout = out
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	out.Close()
	exec1(asRole, "INSERT INTO organizations(id,name,slug) VALUES (gen_random_uuid(),'after','after-backup')")
	if err := Restore(ctx, roleURL.String(), false, full); err != nil {
		t.Fatalf("restore of the full schema: %v", err)
	}
	var orgs int
	var schemaVersion int64
	if err := asRole.QueryRow(ctx, "SELECT (SELECT count(*) FROM organizations)::int, (SELECT version FROM schema_migrations)").Scan(&orgs, &schemaVersion); err != nil || orgs != 0 || schemaVersion < 264 {
		t.Fatalf("full restore: organizations=%d version=%d %v", orgs, schemaVersion, err)
	}

	// Not an archive.
	junk := filepath.Join(t.TempDir(), "junk.dump")
	_ = os.WriteFile(junk, []byte("not a dump"), 0o600)
	if err := Restore(ctx, roleURL.String(), false, junk); err == nil || !strings.HasPrefix(err.Error(), "database_restore_archive_invalid") {
		t.Fatalf("junk archive: %v", err)
	}
}
