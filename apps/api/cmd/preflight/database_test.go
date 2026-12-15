package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/url"
	"os"
	"strings"
	"testing"
)

func runDB(t *testing.T, raw string, args ...string) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := runDatabase(context.Background(), args, databaseEnv{url: raw, stdin: strings.NewReader(""), stdout: &out, stderr: &errOut})
	return code, out.String(), errOut.String()
}

// BYODB-UX-1 D3: the interface install.sh and upgrade.sh call. Usage errors exit 2 and touch nothing.
func TestDatabaseModeUsage(t *testing.T) {
	if !isDatabaseMode([]string{"--database-check"}) || isDatabaseMode(nil) || isDatabaseMode([]string{"--json"}) {
		t.Fatal("mode detection")
	}
	for _, args := range [][]string{
		{"--database-check", "--yaml"}, {"--database-check", "--json", "--json"}, {"--database-only", "--json"},
		{"--database-restore", "a", "b"}, {"--database-identity", "--yaml"}, {"--database-dump", "x"}, {"--database-unknown"},
	} {
		if code, _, stderr := runDB(t, "postgres://u:secret@127.0.0.1:1/db", args...); code != exitUsage || !strings.Contains(stderr, "usage:") {
			t.Fatalf("%v: exit %d", args, code)
		}
	}
}

func TestDatabaseCheckNeverPrintsCredentials(t *testing.T) {
	raw := "postgres://secret_user:secret_password@127.0.0.1:1/secret_db?sslmode=disable&connect_timeout=1"
	for _, args := range [][]string{{"--database-check"}, {"--database-check", "--json"}, {"--database-empty-check"}, {"--database-empty-check", "--json"}, {"--database-identity"}, {"--database-identity", "--json"}, {"--database-only"}} {
		code, stdout, stderr := runDB(t, raw, args...)
		want := exitRefused
		if args[0] == "--database-empty-check" || args[0] == "--database-identity" {
			want = exitUnknown // could not check, never "not empty"
		}
		if code != want {
			t.Fatalf("%v: exit %d", args, code)
		}
		if all := stdout + stderr; strings.Contains(all, "secret") || strings.Contains(all, "127.0.0.1") {
			t.Fatalf("%v leaked: %s", args, all)
		}
	}
}

func TestDatabaseCheckAgainstPostgreSQL(t *testing.T) {
	raw := os.Getenv("TUNNEX_TEST_DATABASE_URL")
	if raw == "" {
		t.Skip("TUNNEX_TEST_DATABASE_URL not set")
	}
	code, stdout, _ := runDB(t, raw, "--database-check")
	if code != exitOK || !strings.Contains(stdout, "[ok  ] connection pooling") || !strings.Contains(stdout, "connection headroom") {
		t.Fatalf("exit %d:\n%s", code, stdout)
	}
	code, stdout, _ = runDB(t, raw, "--database-check", "--json")
	var report struct {
		OK      bool   `json:"ok"`
		Pooling string `json:"pooling"`
		Checks  []struct {
			Name, Status, Detail, Fix string
		} `json:"checks"`
	}
	if err := json.Unmarshal([]byte(stdout), &report); err != nil || code != exitOK || !report.OK || report.Pooling != "direct_or_session" || len(report.Checks) != 3 {
		t.Fatalf("exit %d %v: %s", code, err, stdout)
	}
	u, _ := url.Parse(raw)
	if pw, ok := u.User.Password(); ok && strings.Contains(stdout, pw) {
		t.Fatal("password printed")
	}
	if pooled := os.Getenv("TUNNEX_TEST_PGBOUNCER_TRANSACTION_URL"); pooled != "" {
		code, stdout, _ := runDB(t, pooled, "--database-check")
		if code != exitRefused || !strings.Contains(stdout, "[FAIL] connection pooling") || !strings.Contains(stdout, "Fix:") || !strings.Contains(stdout, "REFUSING") {
			t.Fatalf("exit %d:\n%s", code, stdout)
		}
	}
	// The migrated test database is not empty.
	code, _, stderr := runDB(t, raw, "--database-empty-check")
	if code != exitRefused || !strings.HasPrefix(stderr, "database_not_empty:") {
		t.Fatalf("exit %d: %s", code, stderr)
	}
}

func TestDatabaseIdentityAgainstPostgreSQL(t *testing.T) {
	raw := os.Getenv("TUNNEX_TEST_DATABASE_URL")
	if raw == "" {
		t.Skip("TUNNEX_TEST_DATABASE_URL not set")
	}
	code, stdout, _ := runDB(t, raw, "--database-identity", "--json")
	var id struct {
		Empty            bool    `json:"empty"`
		SchemaVersion    int64   `json:"schema_version"`
		InstallationID   *string `json:"installation_id"`
		ServerVersionNum int     `json:"server_version_num"`
	}
	if err := json.Unmarshal([]byte(stdout), &id); err != nil || code != exitOK || id.Empty || id.SchemaVersion == 0 || id.InstallationID == nil || id.ServerVersionNum < 160000 {
		t.Fatalf("exit %d %v: %s", code, err, stdout)
	}
	if code, stdout, _ := runDB(t, raw, "--database-identity"); code != exitOK || !strings.HasPrefix(stdout, "Database identity: schema version ") {
		t.Fatalf("exit %d: %s", code, stdout)
	}
}
