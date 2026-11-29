// Package accountaudit records sign-in activity in the audit log (OBS-SEC-1 D3).
//
// An account event belongs to the account, not to one organization: the row is written to every
// organization the account is an active member of, or with no organization when it has none.
// Details never carry a password, a code or text typed by an unauthenticated caller.
package accountaudit

import (
	"context"
	"encoding/json"
	"net/netip"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/tunnexio/tunnex/apps/api/db/sqlc"
)

const (
	ActionSignedIn        = "auth.signed_in"
	ActionSignInFailed    = "auth.sign_in_failed"
	ActionSignedOut       = "auth.signed_out"
	ActionPasswordChanged = "auth.password_changed"
	ActionPasswordReset   = "auth.password_reset"

	MethodPassword             = "password"
	MethodPasswordTOTP         = "password_totp"
	MethodPasswordRecoveryCode = "password_recovery_code"
	MethodSSO                  = "sso"

	ReasonWrongPassword      = "wrong_password"
	ReasonPasswordNotSet     = "password_not_set"
	ReasonAccountDeactivated = "account_deactivated"
	ReasonWrongCode          = "wrong_code"
	ReasonTooManyCodes       = "too_many_wrong_codes"
	// ReasonRateLimited: the sign-in was refused because the failure budget was spent (AUTH-SEC-1).
	ReasonRateLimited = "rate_limited"

	// System names the actor of rows nobody was signed in for.
	System = "sign-in"

	failureWindow = time.Minute
	failureCap    = 10000
)

// Store is the one query this package needs; *sqlc.Queries satisfies it inside or outside a transaction.
type Store interface {
	InsertAccountAuditLog(context.Context, sqlc.InsertAccountAuditLogParams) (int64, error)
}

type clientAddrKey struct{}

// WithClientAddr attaches the caller's address, as seen through the trusted proxy chain, to the context.
// An invalid address is not attached.
func WithClientAddr(ctx context.Context, addr netip.Addr) context.Context {
	if !addr.IsValid() {
		return ctx
	}
	return context.WithValue(ctx, clientAddrKey{}, addr)
}

func details(ctx context.Context, extra map[string]any) []byte {
	out := map[string]any{}
	for k, v := range extra {
		out[k] = v
	}
	if addr, ok := ctx.Value(clientAddrKey{}).(netip.Addr); ok && addr.IsValid() {
		out["client_address"] = addr.String()
	}
	raw, err := json.Marshal(out)
	if err != nil {
		return []byte("{}")
	}
	return raw
}

func byPerson(ctx context.Context, q Store, user uuid.UUID, action string, extra map[string]any) error {
	_, err := q.InsertAccountAuditLog(ctx, sqlc.InsertAccountAuditLogParams{
		ActorUserID: pgtype.UUID{Bytes: user, Valid: true}, Action: action, UserID: user, Metadata: details(ctx, extra),
	})
	return err
}

func bySystem(ctx context.Context, q Store, user uuid.UUID, action string, extra map[string]any) error {
	system := System
	_, err := q.InsertAccountAuditLog(ctx, sqlc.InsertAccountAuditLogParams{
		ActorSystem: &system, Action: action, UserID: user, Metadata: details(ctx, extra),
	})
	return err
}

// SignedIn records that a session is about to be created for the account.
func SignedIn(ctx context.Context, q Store, user uuid.UUID, method string) error {
	return byPerson(ctx, q, user, ActionSignedIn, map[string]any{"method": method})
}

// SignedOut records a sign-out.
func SignedOut(ctx context.Context, q Store, user uuid.UUID) error {
	return byPerson(ctx, q, user, ActionSignedOut, nil)
}

// PasswordChanged records that the person replaced their own password.
func PasswordChanged(ctx context.Context, q Store, user uuid.UUID) error {
	return byPerson(ctx, q, user, ActionPasswordChanged, nil)
}

// PasswordReset records that a reset link set a new password. Nobody is signed in at that moment.
func PasswordReset(ctx context.Context, q Store, user uuid.UUID) error {
	return bySystem(ctx, q, user, ActionPasswordReset, nil)
}

// failures bounds failed sign-in rows: one per account per minute, so guessing cannot fill the log.
type failures struct {
	mu   sync.Mutex
	last map[uuid.UUID]time.Time
	now  func() time.Time
}

var recent = &failures{last: map[uuid.UUID]time.Time{}, now: time.Now}

func (f *failures) admit(user uuid.UUID) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	now := f.now()
	if at, ok := f.last[user]; ok && now.Sub(at) < failureWindow {
		return false
	}
	if len(f.last) >= failureCap {
		for id, at := range f.last {
			if now.Sub(at) >= failureWindow {
				delete(f.last, id)
			}
		}
		// Still full of live entries: under that much pressure no further row is admitted this minute.
		if len(f.last) >= failureCap {
			return false
		}
	}
	f.last[user] = now
	return true
}

// SignInFailed records a failed sign-in for an existing account. It reports whether a row was written:
// at most one per account per minute, and the row says so.
func SignInFailed(ctx context.Context, q Store, user uuid.UUID, reason string) (bool, error) {
	if !recent.admit(user) {
		return false, nil
	}
	err := bySystem(ctx, q, user, ActionSignInFailed, map[string]any{
		"reason": reason,
		"note":   "Further failed sign-ins for this account in the same minute are not listed.",
	})
	return err == nil, err
}
