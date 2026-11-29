package auth

import (
	"context"
	"io"
	"log/slog"
	"net/netip"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/tunnexio/tunnex/apps/api/db/sqlc"
	"github.com/tunnexio/tunnex/apps/api/internal/accountaudit"
	"github.com/tunnexio/tunnex/apps/api/internal/testpostgres"
)

// AUTH-SEC-1 with OBS-SEC-1 D3: a sign-in refused by the failure limit is audited for an existing
// account, in the background, and leaves nothing for an email with no account.
func TestSignInRefusedIsAuditedForAnExistingAccountOnly(t *testing.T) {
	ctx, pool := testpostgres.New(t)
	q := sqlc.New(pool)
	org := uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO organizations(id,name,slug) VALUES($1,'refused',$2)`, org, "refused-"+org.String()); err != nil {
		t.Fatal(err)
	}
	email := "Refused-" + uuid.NewString()[:8] + "@authsec1.test"
	user, err := q.CreateUser(ctx, sqlc.CreateUserParams{Email: normalizeEmail(email), Name: "refused"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = pool.Exec(ctx, `INSERT INTO memberships(org_id,user_id,role) VALUES($1,$2,'member')`, org, user.ID); err != nil {
		t.Fatal(err)
	}
	svc := NewService(pool, nil, "https://authsec1.test", nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	finished := make(chan (<-chan struct{}), 2)
	svc.refusedDone = func(done <-chan struct{}) { finished <- done }
	wait := func() {
		t.Helper()
		select {
		case done := <-finished:
			select {
			case <-done:
			case <-time.After(10 * time.Second):
				t.Fatal("the background audit did not finish")
			}
		case <-time.After(time.Second):
			t.Fatal("no background audit was started")
		}
	}
	// The request context is cancelled as soon as the handler answers; the audit must not depend on it.
	request, cancel := context.WithCancel(accountaudit.WithClientAddr(ctx, netip.MustParseAddr("203.0.113.44")))
	svc.SignInRefused(request, "  "+email+" ", accountaudit.ReasonRateLimited)
	cancel()
	wait()
	var rows int
	var reason, address, system string
	var rowOrg uuid.UUID
	if err = pool.QueryRow(ctx, `SELECT count(*), min(metadata->>'reason'), min(metadata->>'client_address'), min(actor_system), (array_agg(org_id))[1]
		FROM audit_logs WHERE action='auth.sign_in_failed' AND target_id=$1`, user.ID.String()).Scan(&rows, &reason, &address, &system, &rowOrg); err != nil {
		t.Fatal(err)
	}
	if rows != 1 || reason != "rate_limited" || address != "203.0.113.44" || system != "sign-in" || rowOrg != org {
		t.Fatalf("rows=%d reason=%q address=%q system=%q org=%s", rows, reason, address, system, rowOrg)
	}

	svc.SignInRefused(ctx, "nobody-"+uuid.NewString()[:8]+"@authsec1.test", accountaudit.ReasonRateLimited)
	wait()
	var total int
	if err = pool.QueryRow(ctx, `SELECT count(*) FROM audit_logs`).Scan(&total); err != nil || total != 1 {
		t.Fatalf("an email with no account wrote audit rows: %d %v", total, err)
	}
	// A service with no store is a no-op, not a panic.
	var none *Service
	none.SignInRefused(ctx, email, accountaudit.ReasonRateLimited)
}
