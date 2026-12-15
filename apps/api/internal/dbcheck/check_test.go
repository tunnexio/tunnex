package dbcheck

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestValidateURL(t *testing.T) {
	for _, tc := range []struct {
		url     string
		tls, ok bool
	}{
		{"postgres://u:p@db.internal/cp?sslmode=verify-full", true, true},
		{"postgresql://u:p@db.internal:5432/cp?sslmode=verify-full", true, true},
		{"postgres://u:p@db/cp?sslmode=disable", false, true},
		{"postgres://u:p@db/cp?sslmode=require", true, false},
		{"postgres://u:p@db/cp", true, false},
		{"postgres://u:p@db", false, false},
		{"mysql://u:p@db/cp", false, false},
		{"postgres://secret%ZZ@db/cp", false, false},
		{"postgres://u:p@db/cp?sslmode=verify-full&sslmode=disable", true, false},
		{"postgres://u:p@db/cp?sslmode=verify-full&sslrootcert=%ZZ", true, false},
		{"postgres://u:p@db/cp?sslmode=verify-full#fragment", true, false},
		{"postgres://u:p@db/cp?host=somewhere-else", false, false},
		{"postgres://u:p@db/cp?sslmode=verify-full&channel_binding=require", true, true},
		{"postgres://u:p@db/cp?sslmode=verify-full&channel_binding=prefer", true, true},
		{"postgres://u:p@db/cp?sslmode=verify-full&channel_binding=disable", true, true},
		{"postgres://u:p@db/cp?sslmode=verify-full&channel_binding=invalid", true, false},
		{"postgres://u:p@db/cp?sslmode=verify-full&channel_binding=", true, false},
	} {
		if got := ValidateURL(tc.url, tc.tls); (got == nil) != tc.ok {
			t.Errorf("valid=%v want %v", got == nil, tc.ok)
		}
	}
}

func TestBackupClientsMatchServerMajor(t *testing.T) {
	for _, version := range []int{160000, 160014, 170000, 170010, 180006} {
		for _, tool := range []string{"pg_dump", "pg_restore"} {
			path, err := NativeToolPath(version, tool)
			if err != nil || !strings.Contains(path, "/postgresql"+strconv.Itoa(version/10000)+"/"+tool) {
				t.Fatalf("version %d tool %s: %q %v", version, tool, path, err)
			}
		}
	}
	for _, version := range []int{-1, 0, 150099, 190000} {
		if _, err := NativeToolPath(version, "pg_dump"); err == nil {
			t.Fatalf("accepted unsupported version %d", version)
		}
	}
	if _, err := NativeToolPath(160000, "../../bin/sh"); err == nil {
		t.Fatal("accepted arbitrary tool")
	}
}

func TestBackupPreservesRequiredChannelBinding(t *testing.T) {
	env, err := DumpEnvironment("postgres://u:p@db/cp?sslmode=verify-full&channel_binding=require", []string{"PGCHANNELBINDING=disable"})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(env, "\n")
	if !strings.Contains(joined, "PGCHANNELBINDING=require") || strings.Contains(joined, "PGCHANNELBINDING=disable") {
		t.Fatal("backup dropped or downgraded channel binding")
	}
}

func TestRunAgainstPostgreSQL(t *testing.T) {
	raw := os.Getenv("TUNNEX_TEST_DATABASE_URL")
	if raw == "" {
		t.Skip("requires isolated migrated PostgreSQL test database")
	}
	for _, migration := range []bool{false, true} {
		if err := Run(context.Background(), raw, false, migration); err != nil {
			t.Fatal(err)
		}
	}
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal("invalid test database URL")
	}
	u.User = url.UserPassword("byodb_nonexistent_fixture_role", "must-not-appear-in-errors")
	err = Run(context.Background(), u.String(), false, true)
	if err == nil || !strings.HasPrefix(err.Error(), "database_auth_failed:") {
		t.Fatalf("expected redacted auth refusal, got %v", err)
	}
	if strings.Contains(err.Error(), "must-not-appear") {
		t.Fatal("credential leaked")
	}
}

func TestErrorsAreRedacted(t *testing.T) {
	for _, err := range []error{errors.New("password=TOPSECRET"), &net.DNSError{Err: "TOPSECRET"}, &pgconn.PgError{Code: "28P01", Message: "TOPSECRET"}} {
		if strings.Contains(SafeError(err), "TOPSECRET") {
			t.Fatal("credential leaked")
		}
	}
}

func TestDumpEnvironmentUsesPlainDatabaseAndOverridesAmbientTarget(t *testing.T) {
	env, err := DumpEnvironment("postgres://alice:p%24word@db.internal:5433/controlplane?sslmode=verify-full", []string{"PGHOST=wrong-host", "PGSERVICE=wrong-service", "PATH=/bin"})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(env, "\n")
	for _, want := range []string{"PGHOST=db.internal", "PGPORT=5433", "PGDATABASE=controlplane", "PGUSER=alice", "PGPASSWORD=p$word", "PGSSLMODE=verify-full", "PATH=/bin"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %s", strings.Split(want, "=")[0])
		}
	}
	if strings.Contains(joined, "wrong-") || strings.Contains(joined, "postgres://") {
		t.Fatal("wrong backup target or unexpanded URI")
	}
}

func TestDumpEnvironmentPreservesEffectiveChannelBinding(t *testing.T) {
	t.Setenv("PGCHANNELBINDING", "require")
	for _, tc := range []struct{ query, want string }{
		{"", "require"}, {"&channel_binding=prefer", "prefer"}, {"&channel_binding=disable", "disable"},
	} {
		env, err := DumpEnvironment("postgres://fixture@localhost/fixture?sslmode=verify-full"+tc.query, []string{"PGCHANNELBINDING=disable"})
		if err != nil {
			t.Fatal(err)
		}
		count := 0
		for _, value := range env {
			if strings.HasPrefix(value, "PGCHANNELBINDING=") {
				count++
				if value != "PGCHANNELBINDING="+tc.want {
					t.Fatal("effective binding requirement changed")
				}
			}
		}
		if count != 1 {
			t.Fatal("missing or duplicate channel binding environment")
		}
	}
}

func TestDumpEnvironmentPreservesEffectiveTrust(t *testing.T) {
	t.Setenv("PGSSLROOTCERT", "")
	env, err := DumpEnvironment("postgres://fixture@localhost/fixture?sslmode=verify-full", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(env, "\n"), "PGSSLROOTCERT=system") {
		t.Fatal("system trust lost")
	}
	t.Setenv("PGSSLROOTCERT", "system")
	env, err = DumpEnvironment("postgres://fixture@localhost/fixture?sslmode=verify-full", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(env, "\n"), "PGSSLROOTCERT=system") {
		t.Fatal("environment trust lost")
	}
	t.Setenv("PGSSLROOTCERT", "/nonexistent/environment-root.crt")
	env, err = DumpEnvironment("postgres://fixture@localhost/fixture?sslmode=verify-full&sslrootcert=system", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(env, "\n"), "PGSSLROOTCERT=system") {
		t.Fatal("URL trust precedence lost")
	}
	env, err = DumpEnvironment("postgres://fixture@localhost/fixture?sslmode=verify-full&sslrootcert=", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(env, "\n"), "PGSSLROOTCERT=system") {
		t.Fatal("explicit empty URL must override ambient root")
	}
}

// BYODB-UX-1 D11: pool_max_conns is an accepted URL parameter, bounded 8-200, digits only.
func TestPoolMaxConnsIsAcceptedAndBounded(t *testing.T) {
	base := "postgres://u:p@db.internal/cp?sslmode=verify-full&pool_max_conns="
	for value, ok := range map[string]bool{"8": true, "16": true, "200": true, "7": false, "0": false, "201": false,
		"-8": false, "+8": false, "8.5": false, "": false, "ten": false, "08": true} {
		if got := ValidateURL(base+value, true); (got == nil) != ok {
			t.Errorf("pool_max_conns=%q: valid=%v want %v (%v)", value, got == nil, ok, got)
		}
	}
	if err := ValidateURL("postgres://u:p@db.internal/cp?sslmode=verify-full&pool_min_conns=2", true); err == nil {
		t.Fatal("other pool parameters stay unsupported")
	}
	if PoolBudget("postgres://u:p@db.internal/cp?sslmode=verify-full&pool_max_conns=8") != 8 {
		t.Fatal("explicit pool size not used")
	}
}

// BYODB-UX-1 D3, D11: headroom is the pool plus migration and backup connections against what the server
// still allows; too little is a warning, never a refusal.
func TestConnectionHeadroom(t *testing.T) {
	for _, tc := range []struct {
		name string
		h    Headroom
		want string
	}{
		{"plenty", Headroom{Pool: 16, MaxConnections: 100, Reserved: 3, InUse: 10, RoleLimit: -1}, StatusPass},
		{"exact", Headroom{Pool: 16, MaxConnections: 21, Reserved: 3, InUse: 0, RoleLimit: -1}, StatusPass},
		{"small tier", Headroom{Pool: 16, MaxConnections: 25, Reserved: 3, InUse: 5, RoleLimit: -1}, StatusWarn},
		{"role limit", Headroom{Pool: 16, MaxConnections: 500, Reserved: 3, InUse: 5, RoleLimit: 10, RoleInUse: 0}, StatusWarn},
	} {
		got := tc.h.Finding()
		if got.Status != tc.want || got.Name != "connection headroom" || got.Detail == "" {
			t.Errorf("%s: %+v, want %s", tc.name, got, tc.want)
		}
		if tc.want == StatusWarn && !strings.Contains(got.Fix, "pool_max_conns") {
			t.Errorf("%s: no fix named: %+v", tc.name, got)
		}
	}
}

// BYODB-UX-1 D7: a real driver connection error names user, database and host; SafeError never does.
func TestConnectErrorIsRedacted(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := pgx.Connect(ctx, "postgres://secret_user:secret_password@127.0.0.1:1/secret_database?sslmode=disable&connect_timeout=1")
	if err == nil {
		t.Skip("something listens on port 1")
	}
	if !strings.Contains(err.Error(), "secret_user") {
		t.Log("driver error no longer names the user; the redaction still holds")
	}
	if got := SafeError(err); strings.Contains(got, "secret") || strings.Contains(got, "127.0.0.1") {
		t.Fatalf("leaked: %q", got)
	}
}

func TestInspectAgainstPostgreSQL(t *testing.T) {
	raw := os.Getenv("TUNNEX_TEST_DATABASE_URL")
	if raw == "" {
		t.Skip("requires isolated migrated PostgreSQL test database")
	}
	report := Inspect(context.Background(), raw, false)
	if !report.OK || report.Pooling != "direct_or_session" || len(report.Checks) != 3 {
		t.Fatalf("%+v", report)
	}
	for _, c := range report.Checks {
		if c.Status == StatusFail {
			t.Fatalf("%+v", c)
		}
	}
	if pooled := os.Getenv("TUNNEX_TEST_PGBOUNCER_TRANSACTION_URL"); pooled != "" {
		report := Inspect(context.Background(), pooled, false)
		if report.OK || report.Pooling != "transaction" {
			t.Fatalf("transaction pooling not refused: %+v", report)
		}
		var found bool
		for _, c := range report.Checks {
			if c.Name == "connection pooling" {
				found = c.Status == StatusFail && strings.Contains(c.Fix, "session")
			}
		}
		if !found {
			t.Fatalf("no pooling refusal with a fix: %+v", report)
		}
	}
	u, _ := url.Parse(raw)
	u.User = url.UserPassword("byodb_nonexistent_fixture_role", "must-not-appear-in-errors")
	bad := Inspect(context.Background(), u.String(), false)
	if bad.OK || len(bad.Checks) != 1 || bad.Checks[0].Status != StatusFail || strings.Contains(bad.Checks[0].Detail, "must-not-appear") {
		t.Fatalf("%+v", bad)
	}
}

func TestLogErrorRedactsOnlyConnectionErrors(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := pgx.Connect(ctx, "postgres://secret_user:pw@127.0.0.1:1/secret_db?sslmode=disable&connect_timeout=1")
	if err == nil {
		t.Skip("something listens on port 1")
	}
	for _, e := range []error{err, fmt.Errorf("acquire: %w", err), errors.New(fmt.Errorf("x: %w", err).Error())} {
		if got := LogError(e); strings.Contains(got, "secret") || strings.Contains(got, "127.0.0.1") || !IsConnectionError(e) {
			t.Fatalf("leaked or missed: %q", got)
		}
	}
	plain := errors.New("webhook returned 500")
	if LogError(plain) != plain.Error() || IsConnectionError(plain) || LogError(nil) != "" {
		t.Fatal("a non-database error was changed")
	}
}

// A connection that breaks after it was established fails with a bare network error naming the
// database's address (found on the BYODB walk: "read tcp 172.18.0.4:54200->10.188.80.3:5432: read:
// connection reset by peer"). It is redacted; network errors to other ports are not.
func TestLogErrorRedactsBrokenDatabaseConnections(t *testing.T) {
	t.Cleanup(func() { RegisterDatabaseURL("") })
	opErr := func(addr string) error {
		remote, err := net.ResolveTCPAddr("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		return &net.OpError{Op: "read", Net: "tcp", Addr: remote, Err: errors.New("read: connection reset by peer")}
	}
	RegisterDatabaseURL("")
	for _, e := range []error{opErr("10.188.80.3:5432"), fmt.Errorf("alert delivery: %w", opErr("10.188.80.3:5432"))} {
		if got := LogError(e); strings.Contains(got, "10.188.80.3") || !IsConnectionError(e) {
			t.Fatalf("leaked or missed: %q", got)
		}
	}
	other := opErr("203.0.113.7:443")
	if LogError(other) != other.Error() || IsConnectionError(other) {
		t.Fatalf("a network error to another port was changed: %q", LogError(other))
	}
	RegisterDatabaseURL("postgres://u:p@db.example.internal.:6432/tunnex?sslmode=verify-full")
	if got := LogError(opErr("10.0.0.9:6432")); strings.Contains(got, "10.0.0.9") {
		t.Fatalf("the registered database port was not redacted: %q", got)
	}
	if IsConnectionError(opErr("10.0.0.9:5432")) {
		t.Fatal("port 5432 was redacted although the database uses 6432")
	}
}
