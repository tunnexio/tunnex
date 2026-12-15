package dbpooling

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// BYODB-UX-1 D3/D4: one detector, shared by the scheduler's leader election and the preflight. These
// tests run against a real server (direct) and, when TUNNEX_TEST_PGBOUNCER_TRANSACTION_URL and
// TUNNEX_TEST_PGBOUNCER_SESSION_URL are set, against PgBouncer in transaction and session mode. A fake
// would test nothing: the question is what a real proxy does to a session.

func connect(t *testing.T, raw string) *pgx.Conn {
	t.Helper()
	cfg, err := pgx.ParseConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	// The detector must not depend on the statement cache: transaction poolers without prepared
	// statement support reject it, and the preflight connects in this mode.
	cfg.DefaultQueryExecMode = pgx.QueryExecModeSimpleProtocol
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	return conn
}

func probe(t *testing.T, raw string, second bool) (Mode, error) {
	t.Helper()
	primary := connect(t, raw)
	var other Querier
	if second {
		other = connect(t, raw)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return Probe(ctx, primary, other)
}

func TestDirectConnectionIsAPersistentSession(t *testing.T) {
	raw := os.Getenv("TUNNEX_TEST_DATABASE_URL")
	if raw == "" {
		t.Skip("TUNNEX_TEST_DATABASE_URL not set")
	}
	mode, err := probe(t, raw, true)
	if err != nil || mode != Session {
		t.Fatalf("mode=%q err=%v, want %q", mode, err, Session)
	}
	// Without a second connection the answer is unknown, never a pass.
	if mode, err := probe(t, raw, false); mode != Unknown || !errors.Is(err, ErrNoSecondConnection) {
		t.Fatalf("one connection: mode=%q err=%v", mode, err)
	}
	// The probe leaves nothing behind on the session it used, and runs on the extended-protocol default
	// connection too (its statements use the simple protocol themselves).
	cfg, _ := pgx.ParseConfig(raw)
	conn, err := pgx.ConnectConfig(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(context.Background())
	if _, err := Probe(context.Background(), conn, connect(t, raw)); err != nil {
		t.Fatal(err)
	}
	var left string
	if err := conn.QueryRow(context.Background(), "SELECT coalesce(current_setting('"+probeSetting+"', true), '')").Scan(&left); err != nil || left != "" {
		t.Fatalf("probe marker left on the session: %q %v", left, err)
	}
}

func TestTransactionPoolingIsRefused(t *testing.T) {
	raw := os.Getenv("TUNNEX_TEST_PGBOUNCER_TRANSACTION_URL")
	if raw == "" {
		t.Skip("TUNNEX_TEST_PGBOUNCER_TRANSACTION_URL not set")
	}
	for i := 0; i < 5; i++ {
		mode, err := probe(t, raw, true)
		if mode != Transaction || !errors.Is(err, ErrTransactionPooling) {
			t.Fatalf("run %d: mode=%q err=%v, want transaction pooling refused", i, mode, err)
		}
	}
}

func TestSessionPoolingIsAccepted(t *testing.T) {
	raw := os.Getenv("TUNNEX_TEST_PGBOUNCER_SESSION_URL")
	if raw == "" {
		t.Skip("TUNNEX_TEST_PGBOUNCER_SESSION_URL not set")
	}
	mode, err := probe(t, raw, true)
	if err != nil || mode != Session {
		t.Fatalf("mode=%q err=%v, want %q", mode, err, Session)
	}
}

type failingRow struct{}

func (failingRow) Scan(...any) error { return errors.New("password=TOPSECRET connection lost") }

type failingQuerier struct{}

func (failingQuerier) QueryRow(context.Context, string, ...any) pgx.Row { return failingRow{} }

func TestProbeFailureIsUnknownNotSession(t *testing.T) {
	mode, err := Probe(context.Background(), failingQuerier{}, failingQuerier{})
	if mode != Unknown || err == nil || errors.Is(err, ErrTransactionPooling) {
		t.Fatalf("mode=%q err=%v: a failed probe must be unknown, never a pass and never a pooling verdict", mode, err)
	}
	if _, err := Probe(context.Background(), nil, nil); err == nil {
		t.Fatal("nil connection accepted")
	}
}
