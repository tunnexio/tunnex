package cmd_test

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// BYODB-UX-1 D7: database connection errors logged by the API's startup, migrate and preflight go through
// dbcheck.SafeError. A pgx connection error names the host, user and database; these lines run when the
// database is unreachable, which is exactly when an operator pastes logs into a ticket.
func TestDatabaseErrorsAreRedactedAtStartup(t *testing.T) {
	read := func(path string) string {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	server := read("server/main.go")
	for _, event := range []string{"db_unreachable", "db_pool_failed", "auto_migrate_failed"} {
		re := regexp.MustCompile(`(?s)logger\.Error\("` + event + `",[^)]*\)[^)]*\)`)
		calls := re.FindAllString(server, -1)
		if len(calls) == 0 {
			t.Fatalf("%s: log call not found", event)
		}
		for _, call := range calls {
			if strings.Contains(call, "err.Error()") || (strings.Contains(call, "err") && !strings.Contains(call, "dbcheck.SafeError(err)") && !strings.Contains(call, "DATABASE_URL is empty")) {
				t.Fatalf("%s logs an unredacted database error: %s", event, call)
			}
		}
	}
	// Every error the server's own loops log goes through dbcheck.LogError (connection errors redacted,
	// others unchanged); the logger's ReplaceAttr is the backstop for other packages.
	if regexp.MustCompile(`\.Error\(\)`).MatchString(server) {
		for _, line := range strings.Split(server, "\n") {
			if strings.Contains(line, ".Error()") {
				t.Fatalf("server logs a raw error: %s", strings.TrimSpace(line))
			}
		}
	}
	if !strings.Contains(read("../internal/log/log.go"), "ReplaceAttr: RedactDatabaseErrors") {
		t.Fatal("the server logger lost its database error redaction")
	}
	migrate := read("migrate/main.go")
	for _, line := range strings.Split(migrate, "\n") {
		// dbcheck.Run returns redacted codes; every other error goes through SafeError.
		if strings.Contains(line, "err.Error()") && !strings.Contains(line, "database_preflight_failed") {
			t.Fatalf("migrate logs an unredacted error: %s", strings.TrimSpace(line))
		}
	}
	if strings.Contains(read("preflight/main.go"), "err.Error()") {
		t.Fatal("preflight prints an unredacted error")
	}
	// The database modes reach the database only through dbcheck, whose errors are redacted codes.
	if strings.Contains(read("preflight/database.go"), "jackc/pgx") {
		t.Fatal("preflight's database modes use the driver directly; go through dbcheck")
	}
}
