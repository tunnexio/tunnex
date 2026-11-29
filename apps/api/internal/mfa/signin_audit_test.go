package mfa

import (
	"testing"

	"github.com/tunnexio/tunnex/apps/api/db/sqlc"
	"github.com/tunnexio/tunnex/apps/api/internal/testpostgres"
)

// OBS-SEC-1 D3: a wrong second-step code at sign-in is audited as a system row about the account.
func TestWrongSignInCodeIsAudited(t *testing.T) {
	ctx, pool := testpostgres.New(t)
	f := seed(t, pool)
	svc, clock := newSvc(t, pool)
	enroll(t, svc, clock, f.userA)
	user, err := sqlc.New(pool).GetUserByID(ctx, f.userA)
	if err != nil {
		t.Fatal(err)
	}
	challenge, _, err := svc.CreateChallengeWithAuthority(ctx, f.userA, user.AppAuthEpoch)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if _, _, err = svc.VerifyChallenge(ctx, challenge, "000000"); code(err) != "invalid_code" {
			t.Fatal("wrong code", err)
		}
	}
	var rows int
	var system, reason string
	if err = pool.QueryRow(ctx, `SELECT count(*), min(actor_system), min(metadata->>'reason') FROM audit_logs
		WHERE action='auth.sign_in_failed' AND target_type='user' AND target_id=$1 AND actor_user_id IS NULL`, f.userA.String()).Scan(&rows, &system, &reason); err != nil {
		t.Fatal(err)
	}
	// Two wrong codes in one minute are one row.
	if rows != 1 || system != "sign-in" || reason != "wrong_code" {
		t.Fatalf("rows=%d system=%q reason=%q", rows, system, reason)
	}
}
