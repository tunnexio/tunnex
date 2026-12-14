package dbstatus

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

type outage struct{ from, to time.Time }

func monitor(t *testing.T) (*Monitor, *time.Time, *[]outage, *error) {
	t.Helper()
	now := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	var reports []outage
	var fail error
	m := NewMonitor(nil, func(_ context.Context, from, to time.Time) error {
		if fail != nil {
			return fail
		}
		reports = append(reports, outage{from, to})
		return nil
	})
	m.now = func() time.Time { return now }
	return m, &now, &reports, &fail
}

// BYODB-UX-1 D6: an outage is recorded on recovery, from the first failed check to the first good one;
// nothing is reported while it is down, and a single failed check is a blip, not an outage.
func TestOutageIsReportedOnRecovery(t *testing.T) {
	m, now, reports, _ := monitor(t)
	down := errors.New("password=TOPSECRET unreachable")
	m.observe(context.Background(), nil)
	*now = now.Add(10 * time.Second)
	m.observe(context.Background(), down) // first failure: 10:00:10
	if m.Reachable() {
		t.Fatal("still reachable after a failed check")
	}
	for i := 0; i < 5; i++ {
		*now = now.Add(10 * time.Second)
		m.observe(context.Background(), down)
	}
	if len(*reports) != 0 {
		t.Fatal("reported while the database was down")
	}
	*now = now.Add(10 * time.Second) // 10:01:10
	m.observe(context.Background(), nil)
	if !m.Reachable() || len(*reports) != 1 {
		t.Fatalf("reachable=%v reports=%v", m.Reachable(), *reports)
	}
	got := (*reports)[0]
	if got.to.Sub(got.from) != time.Minute {
		t.Fatalf("outage %v to %v, want one minute", got.from, got.to)
	}
	// A blip: one failed check, then fine. Not an outage.
	*now = now.Add(10 * time.Second)
	m.observe(context.Background(), down)
	*now = now.Add(10 * time.Second)
	m.observe(context.Background(), nil)
	if len(*reports) != 1 {
		t.Fatalf("a single failed check was reported: %v", *reports)
	}
}

func TestOutageReportIsRetried(t *testing.T) {
	m, now, reports, fail := monitor(t)
	down := errors.New("down")
	for i := 0; i < 3; i++ {
		*now = now.Add(10 * time.Second)
		m.observe(context.Background(), down)
	}
	*fail = errors.New("alert store unavailable")
	*now = now.Add(10 * time.Second)
	m.observe(context.Background(), nil)
	if len(*reports) != 0 {
		t.Fatal("reported despite failure")
	}
	*fail = nil
	*now = now.Add(10 * time.Second)
	m.observe(context.Background(), nil)
	if len(*reports) != 1 || (*reports)[0].to.Sub((*reports)[0].from) != 30*time.Second {
		t.Fatalf("retry did not report the original window: %v", *reports)
	}
}

func TestCollectNeverNamesCredentials(t *testing.T) {
	raw := os.Getenv("TUNNEX_TEST_DATABASE_URL")
	if raw == "" {
		t.Skip("TUNNEX_TEST_DATABASE_URL not set")
	}
	pool, err := pgxpool.New(context.Background(), raw)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	src := &Source{Pool: pool, URL: raw, External: true, Scheduler: func() string { return "following" }}
	st := src.Collect(context.Background())
	if st.Mode != "external" || !st.Reachable || st.Host == "" || st.Database == "" || st.ServerVersion == "" ||
		st.Pooling != "direct_or_session" || st.PoolMax <= 0 || st.SchedulerState != "following" || st.TLSVerified {
		t.Fatalf("%+v", st)
	}
	user := strings.SplitN(strings.TrimPrefix(strings.TrimPrefix(raw, "postgres://"), "postgresql://"), ":", 2)[0]
	for _, field := range []string{st.Host, st.Database, st.ServerVersion, st.Pooling} {
		if user != "" && strings.Contains(field, user+":") {
			t.Fatalf("credential in %q", field)
		}
	}
	// Unreachable: still an answer, with what is known.
	dead, err := pgxpool.New(context.Background(), "postgres://u:secret@127.0.0.1:1/db?sslmode=disable&connect_timeout=1")
	if err != nil {
		t.Fatal(err)
	}
	defer dead.Close()
	st = (&Source{Pool: dead, URL: "postgres://u:secret@127.0.0.1:1/db?sslmode=disable", Scheduler: func() string { return "database_unavailable" }}).Collect(context.Background())
	if st.Reachable || st.Mode != "bundled" || st.Host != "127.0.0.1" || st.Pooling != "unknown" {
		t.Fatalf("%+v", st)
	}
}

// A ping that timed out waiting for a busy pool is not an outage; a timeout with free connections is.
func TestBusyPoolIsNotAnOutage(t *testing.T) {
	busy := true
	m := NewMonitor(func(context.Context) error { return context.DeadlineExceeded }, nil).WithSaturation(func() bool { return busy })
	if _, known := m.check(context.Background()); known {
		t.Fatal("a saturated pool's timeout counted as evidence")
	}
	busy = false
	if err, known := m.check(context.Background()); !known || err == nil {
		t.Fatal("a timeout with free connections was ignored")
	}
	m = NewMonitor(func(context.Context) error { return errors.New("connection refused") }, nil).WithSaturation(func() bool { return true })
	if err, known := m.check(context.Background()); !known || err == nil {
		t.Fatal("a refused connection was ignored because the pool was busy")
	}
}
