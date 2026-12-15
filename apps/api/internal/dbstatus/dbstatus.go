// Package dbstatus answers "what database is this control plane on, and is it healthy?" for server
// administrators (BYODB-UX-1 D5), and notices database outages so they are recorded on recovery (D6).
//
// It never reads or returns credentials: the host, port and database name come from the URL, the rest from
// the server and this process's pool.
package dbstatus

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tunnexio/tunnex/apps/api/internal/dbcheck"
	"github.com/tunnexio/tunnex/apps/api/internal/dbpooling"
	"github.com/tunnexio/tunnex/apps/api/internal/leader"
)

// Status is the database card's data.
type Status struct {
	Mode             string // bundled | external
	Host             string
	Port             string
	Database         string
	Reachable        bool
	ServerVersion    string
	TLSVerified      bool
	Pooling          string // direct_or_session | transaction | unknown
	SchedulerState   string // this API server: starting | leading | following | paused_transaction_pooling | database_unavailable
	SchedulerElected bool   // some API server holds scheduler leadership
	PoolMax          int
	ConnectionsInUse int
	ConnectionsOpen  int
	CheckedAt        time.Time
}

// Source collects a Status.
type Source struct {
	Pool      *pgxpool.Pool
	URL       string
	External  bool
	Scheduler func() string
}

// Collect never fails: what cannot be read is reported as unknown or unreachable.
func (s *Source) Collect(parent context.Context) Status {
	st := Status{Mode: "bundled", Pooling: string(dbpooling.Unknown), SchedulerState: "starting", CheckedAt: time.Now().UTC()}
	if s.External {
		st.Mode = "external"
	}
	st.Host, st.Port, st.Database = dbcheck.Target(s.URL)
	if s.Scheduler != nil {
		st.SchedulerState = s.Scheduler()
	}
	if s.Pool == nil {
		return st
	}
	stat := s.Pool.Stat()
	st.PoolMax, st.ConnectionsInUse, st.ConnectionsOpen = int(stat.MaxConns()), int(stat.AcquiredConns()), int(stat.TotalConns())
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	conn, err := s.Pool.Acquire(ctx)
	if err != nil {
		return st
	}
	defer conn.Release()
	var ssl bool
	if err := conn.QueryRow(ctx, `SELECT current_setting('server_version'),
		coalesce((SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()), false),
		EXISTS (SELECT 1 FROM pg_locks WHERE locktype = 'advisory' AND granted AND objsubid = 1
		  AND ((classid::bigint << 32) | (objid::bigint & 4294967295)) = $1)`, leader.SchedulerLockKey).Scan(
		&st.ServerVersion, &ssl, &st.SchedulerElected); err != nil {
		return st
	}
	st.Reachable = true
	// Verified means encrypted AND the certificate and host name were checked (sslmode=verify-full).
	st.TLSVerified = ssl && sslMode(s.URL) == "verify-full"
	if st.SchedulerState == "paused_transaction_pooling" {
		st.Pooling = string(dbpooling.Transaction)
		return st
	}
	var other dbpooling.Querier
	acqCtx, stop := context.WithTimeout(ctx, time.Second)
	second, err := s.Pool.Acquire(acqCtx)
	stop()
	if err == nil {
		defer second.Release()
		other = second
	}
	if mode, _ := dbpooling.Probe(ctx, conn, other); mode != "" {
		st.Pooling = string(mode)
	}
	return st
}

func sslMode(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u == nil {
		return ""
	}
	return strings.ToLower(u.Query().Get("sslmode"))
}

// Monitor checks the database at an interval and reports each outage once it is over (D6). Nothing is
// written while the database is down; the report is retried until it is recorded.
type Monitor struct {
	ping        func(context.Context) error
	saturated   func() bool
	onRecovered func(ctx context.Context, from, to time.Time) error
	now         func() time.Time
	interval    time.Duration

	mu        sync.Mutex
	failures  int
	downSince time.Time
	pending   *[2]time.Time
	reachable atomic.Bool
}

// MinOutageChecks failed checks in a row make an outage; one is a blip.
const MinOutageChecks = 2

func NewMonitor(ping func(context.Context) error, onRecovered func(ctx context.Context, from, to time.Time) error) *Monitor {
	m := &Monitor{ping: ping, onRecovered: onRecovered, now: time.Now, interval: 10 * time.Second}
	m.reachable.Store(true)
	return m
}

// WithSaturation tells the monitor when every pool connection is in use (pool.Stat()), so a ping that
// waited for a connection is not mistaken for an outage.
func (m *Monitor) WithSaturation(saturated func() bool) *Monitor {
	m.saturated = saturated
	return m
}

// Reachable is the last check's answer.
func (m *Monitor) Reachable() bool { return m.reachable.Load() }

// Run checks until ctx ends.
func (m *Monitor) Run(ctx context.Context) {
	t := time.NewTicker(m.interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			err, known := m.check(ctx)
			if ctx.Err() != nil {
				return
			}
			if known {
				m.observe(ctx, err)
			}
		}
	}
}

// check pings once. A ping that ran out of time while every pool connection was in use says the API is
// busy, not that the database is unreachable: it is not evidence either way (known=false).
func (m *Monitor) check(ctx context.Context) (err error, known bool) {
	pingCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	err = m.ping(pingCtx)
	if err != nil && errors.Is(err, context.DeadlineExceeded) && m.saturated != nil && m.saturated() {
		return err, false
	}
	return err, true
}

func (m *Monitor) observe(ctx context.Context, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now().UTC()
	if err != nil {
		if m.failures == 0 {
			m.downSince = now
		}
		m.failures++
		m.reachable.Store(false)
		return
	}
	m.reachable.Store(true)
	if m.failures >= MinOutageChecks && m.pending == nil {
		m.pending = &[2]time.Time{m.downSince, now}
	}
	m.failures = 0
	if m.pending == nil || m.onRecovered == nil {
		return
	}
	reportCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if m.onRecovered(reportCtx, m.pending[0], m.pending[1]) == nil {
		m.pending = nil
	}
}
