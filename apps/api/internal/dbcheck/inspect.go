package dbcheck

import (
	"context"
	"fmt"
	"net/url"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/tunnexio/tunnex/apps/api/internal/dbconn"
	"github.com/tunnexio/tunnex/apps/api/internal/dbpooling"
)

// BYODB-UX-1 D3, D4, D11: the full database check an operator runs before installing (install.sh
// --check-database runs `preflight --database-check`). It changes nothing: Run's checks (TLS, version,
// primary, privileges, citext), then connection pooling with the scheduler's own detector, then whether the
// server leaves room for this API's connections.

const (
	StatusPass = "pass"
	StatusWarn = "warn"
	StatusFail = "fail"
)

// ExtraConnections are opened beside the API's pool: one for migrations, one for a backup (pg_dump).
const ExtraConnections = 2

// Finding is one check's verdict. Detail and Fix never contain credentials or the database identity.
type Finding struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail"`
	Fix    string `json:"fix,omitempty"`
}

// Report is the whole check. OK is false when any finding failed; warnings do not refuse.
type Report struct {
	OK            bool      `json:"ok"`
	Pooling       string    `json:"pooling"`
	ServerVersion string    `json:"server_version,omitempty"`
	Checks        []Finding `json:"checks"`
}

// PoolBudget is the most connections the API's pool opens for this URL (pool_max_conns, or the floor).
func PoolBudget(raw string) int {
	cfg, err := dbconn.ParsePoolConfig(raw)
	if err != nil {
		return 0
	}
	return int(cfg.MaxConns)
}

// Headroom compares the API's connection budget with what the server still allows.
type Headroom struct {
	Pool           int // the API pool's maximum
	MaxConnections int // max_connections
	Reserved       int // superuser_reserved_connections + reserved_connections
	InUse          int // other client connections now
	RoleLimit      int // the role's CONNECTION LIMIT, -1 for none
	RoleInUse      int // the role's other connections now
}

func (h Headroom) Finding() Finding {
	need := h.Pool + ExtraConnections
	available := h.MaxConnections - h.Reserved - h.InUse
	detail := fmt.Sprintf("this API server can open up to %d connections (pool %d plus %d for migrations and backups); "+
		"the server allows %d (max_connections %d, %d reserved, %d in use by others)",
		need, h.Pool, ExtraConnections, max(available, 0), h.MaxConnections, h.Reserved, h.InUse)
	fix := "Lower pool_max_conns in the database URL (minimum 8), or raise max_connections on the server (on managed services, a larger tier or the max_connections flag). Each additional API server needs the same again."
	if available < need {
		return Finding{Name: "connection headroom", Status: StatusWarn, Detail: "too little room: " + detail, Fix: fix}
	}
	if h.RoleLimit >= 0 && h.RoleLimit-h.RoleInUse < need {
		return Finding{Name: "connection headroom", Status: StatusWarn,
			Detail: fmt.Sprintf("too little room: the database role's connection limit is %d with %d in use; this API server can open up to %d",
				h.RoleLimit, h.RoleInUse, need),
			Fix: "Raise the role's connection limit (ALTER ROLE ... CONNECTION LIMIT), or lower pool_max_conns in the database URL (minimum 8)."}
	}
	return Finding{Name: "connection headroom", Status: StatusPass, Detail: detail}
}

// Inspect runs the full check. It never returns an error: every failure is a finding.
func Inspect(parent context.Context, raw string, requireTLS bool) Report {
	report := Report{Pooling: string(dbpooling.Unknown)}
	if err := Run(parent, raw, requireTLS, true); err != nil {
		report.Checks = append(report.Checks, Finding{Name: "connection, TLS and privileges", Status: StatusFail, Detail: err.Error()})
		return report
	}
	report.Checks = append(report.Checks, Finding{Name: "connection, TLS and privileges", Status: StatusPass,
		Detail: "connected with the required TLS; supported writable PostgreSQL (16-18); migration privileges and citext present"})
	ctx, cancel := context.WithTimeout(parent, 30*time.Second)
	defer cancel()
	connect := func() (*pgx.Conn, error) {
		cfg, err := dbconn.ParseConfig(raw)
		if err != nil {
			return nil, err
		}
		cfg.ConnectTimeout = 10 * time.Second
		// No statement cache: a transaction pooler without prepared statement support must reach the
		// detector's verdict, not a protocol error.
		cfg.DefaultQueryExecMode = pgx.QueryExecModeSimpleProtocol
		return pgx.ConnectConfig(ctx, cfg)
	}
	primary, err := connect()
	if err != nil {
		report.Checks = append(report.Checks, Finding{Name: "connection pooling", Status: StatusFail, Detail: SafeError(err)})
		return report
	}
	defer primary.Close(context.WithoutCancel(ctx))
	second, err := connect()
	if err != nil {
		report.Checks = append(report.Checks, Finding{Name: "connection pooling", Status: StatusFail, Detail: SafeError(err)})
		return report
	}
	defer second.Close(context.WithoutCancel(ctx))
	mode, err := dbpooling.Probe(ctx, primary, second)
	report.Pooling = string(mode)
	switch mode {
	case dbpooling.Session:
		report.Checks = append(report.Checks, Finding{Name: "connection pooling", Status: StatusPass,
			Detail: "a persistent session (a direct connection or session-mode pooling): scheduled work can run"})
	case dbpooling.Transaction:
		report.Checks = append(report.Checks, Finding{Name: "connection pooling", Status: StatusFail, Detail: dbpooling.Reason, Fix: dbpooling.Fix})
	default:
		report.Checks = append(report.Checks, Finding{Name: "connection pooling", Status: StatusFail, Detail: "could not be checked: " + SafeError(err)})
	}
	h := Headroom{Pool: PoolBudget(raw), RoleLimit: -1}
	var version string
	err = primary.QueryRow(ctx, `SELECT current_setting('server_version'),
		current_setting('max_connections')::int,
		current_setting('superuser_reserved_connections')::int + coalesce(nullif(current_setting('reserved_connections', true), '')::int, 0),
		(SELECT count(*) FROM pg_stat_activity WHERE backend_type = 'client backend' AND pid <> pg_backend_pid())::int,
		(SELECT rolconnlimit FROM pg_roles WHERE rolname = current_user),
		(SELECT count(*) FROM pg_stat_activity WHERE usename = current_user AND pid <> pg_backend_pid())::int`).Scan(
		&version, &h.MaxConnections, &h.Reserved, &h.InUse, &h.RoleLimit, &h.RoleInUse)
	if err != nil {
		report.Checks = append(report.Checks, Finding{Name: "connection headroom", Status: StatusWarn, Detail: "could not be read: " + SafeError(err)})
	} else {
		// The detector's second connection is this check's own; do not count it against the server.
		h.InUse, h.RoleInUse = max(h.InUse-1, 0), max(h.RoleInUse-1, 0)
		report.ServerVersion = version
		report.Checks = append(report.Checks, h.Finding())
	}
	report.OK = true
	for _, c := range report.Checks {
		if c.Status == StatusFail {
			report.OK = false
		}
	}
	return report
}

// Target is the database's location without credentials: host, port and database name.
func Target(raw string) (host, port, database string) {
	u, err := url.Parse(raw)
	if err != nil || u == nil {
		return "", "", ""
	}
	return u.Hostname(), u.Port(), trimSlash(u.Path)
}

func trimSlash(path string) string {
	for len(path) > 0 && path[0] == '/' {
		path = path[1:]
	}
	return path
}
