// Package dbpooling tells a persistent PostgreSQL session from a transaction-pooled one (BYODB-UX-1 D3,
// D4). It is the ONE detector: the scheduler's leader election refuses to lead through transaction pooling
// with it, and the database preflight refuses to install through it with the same answer.
//
// WHY IT MATTERS. Scheduler leadership is a session-scoped advisory lock. Behind a transaction-mode pooler
// (PgBouncer pool_mode=transaction, Amazon RDS Proxy without pinning, Azure's built-in PgBouncer on port
// 6432) the server connection is handed back after every transaction, so the lock and every session setting
// stop belonging to this client. Every replica would win the lock.
//
// HOW. A custom setting (never reported to the client, so a pooler cannot replay it the way PgBouncer
// replays application_name) is set at SESSION level on the primary connection. Then:
//
//  1. a SECOND client connection through the same path reads it. On a real session it can never see it.
//     A transaction pooler with an idle server connection hands that same backend to the second client
//     (PgBouncer reuses the most recently released server connection), which then sees the marker.
//  2. the primary reads it back, with its backend pid. A different backend, or a lost value, is pooling.
//
// WHAT IT CANNOT TELL. A direct connection and a session-mode pooler are indistinguishable from inside a
// session, and both are correct for advisory locks. The answer is Session for both; nothing pretends to
// know which one it is.
package dbpooling

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
)

// Mode is the detector's answer.
type Mode string

const (
	// Session: a persistent PostgreSQL session (a direct connection or session-mode pooling).
	Session Mode = "direct_or_session"
	// Transaction: transaction-mode pooling. Advisory locks and session settings do not hold.
	Transaction Mode = "transaction"
	// Unknown: the probe could not run. Never a pass.
	Unknown Mode = "unknown"
)

// probeSetting is a custom placeholder setting. Custom settings are not GUC_REPORT, so no pooler learns
// or replays it.
const probeSetting = "tunnex.session_probe"

// ErrNoSecondConnection: without a second client connection the check cannot catch a pooler that hands
// this session's backend to another client, so the answer is Unknown, never a pass.
var ErrNoSecondConnection = errors.New("pooling probe needs a second connection")

// simple runs every probe statement with the simple protocol: no prepared statement, so an older
// transaction pooler without prepared statement support still reaches a verdict.
var simple = pgx.QueryExecModeSimpleProtocol

// ErrTransactionPooling is returned with Transaction.
var ErrTransactionPooling = errors.New("the database connection uses transaction pooling: a session setting did not stay with this connection")

// Reason and Fix are the operator-facing sentences shared by the preflight, the alert and the console.
const (
	Reason = "The database connection goes through a transaction-mode pooler (for example PgBouncer in transaction mode, Amazon RDS Proxy, or Azure's built-in PgBouncer on port 6432). Scheduled work needs a persistent session, so it would run on every server at once."
	Fix    = "Connect the control plane to PostgreSQL directly, or set the pooler to session mode (PgBouncer pool_mode=session), then restart the API."
)

// Querier is satisfied by *pgx.Conn and *pgxpool.Conn.
type Querier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// Probe reports whether primary is a persistent session. other is a second client connection through the
// same path (a separate pool connection, or a second dial); it is required, because the read-back on one
// connection alone can land on the same pooled backend. Without it, or when a statement fails, the answer
// is Unknown with an error, which callers must redact before logging.
func Probe(ctx context.Context, primary, other Querier) (Mode, error) {
	if primary == nil {
		return Unknown, errors.New("pooling probe needs a connection")
	}
	if other == nil {
		return Unknown, ErrNoSecondConnection
	}
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return Unknown, err
	}
	marker := hex.EncodeToString(raw[:])
	var firstPID int32
	var ignored string
	if err := primary.QueryRow(ctx, "SELECT set_config('"+probeSetting+"', $1, false), pg_backend_pid()", simple, marker).Scan(&ignored, &firstPID); err != nil {
		return Unknown, fmt.Errorf("pooling probe: %w", err)
	}
	// Clear the marker on every path, so the probe never leaves a setting on a pooled session.
	defer func() {
		_ = primary.QueryRow(context.WithoutCancel(ctx), "SELECT set_config('"+probeSetting+"', '', false)", simple).Scan(&ignored)
	}()
	var seen string
	var otherPID int32
	if err := other.QueryRow(ctx, "SELECT coalesce(current_setting('"+probeSetting+"', true), ''), pg_backend_pid()", simple).Scan(&seen, &otherPID); err != nil {
		return Unknown, fmt.Errorf("pooling probe: %w", err)
	}
	// Another client on this session's own backend, or seeing its setting, is pooling.
	if seen == marker || otherPID == firstPID {
		return Transaction, ErrTransactionPooling
	}
	var back string
	var pid int32
	if err := primary.QueryRow(ctx, "SELECT coalesce(current_setting('"+probeSetting+"', true), ''), pg_backend_pid()", simple).Scan(&back, &pid); err != nil {
		return Unknown, fmt.Errorf("pooling probe: %w", err)
	}
	if back != marker || pid != firstPID {
		return Transaction, ErrTransactionPooling
	}
	return Session, nil
}
