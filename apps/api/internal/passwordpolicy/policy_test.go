package passwordpolicy

import (
	"context"
	"errors"
	"os"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tunnexio/tunnex/apps/api/db/sqlc"
	"github.com/tunnexio/tunnex/apps/api/internal/apierr"
)

func codeOf(err error) string {
	var a *apierr.Error
	if errors.As(err, &a) {
		return a.Code
	}
	return ""
}

// PWD-POL-1 D1: defaults until saved, compare-and-set on the revision, range
// checked, audited. Commits (Save opens its own transaction), so it puts the
// table back the way it found it.
func TestSaveReadConflictAndAudit(t *testing.T) {
	dsn := os.Getenv("TUNNEX_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set TUNNEX_TEST_DATABASE_URL to run this integration test")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	var existing int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM password_policy").Scan(&existing); err != nil {
		t.Fatal(err)
	}
	if existing > 0 {
		t.Skip("a password policy is already saved in this database")
	}
	t.Cleanup(func() { _, _ = pool.Exec(context.Background(), "DELETE FROM password_policy") })

	actor := uuid.New()
	if _, err := pool.Exec(ctx, "INSERT INTO users (id,email,name) VALUES ($1,$2,$3)", actor, "pp-"+actor.String()+"@t", "Policy Admin"); err != nil {
		t.Fatal(err)
	}
	s := New(pool)

	v, err := s.Get(ctx)
	if err != nil || v.Revision != 0 || v.MinLength != 12 || v.MaxLength != 128 || v.RequireLettersAndNumbers {
		t.Fatalf("defaults: %+v %v", v, err)
	}
	if _, err := s.Save(ctx, actor, Update{MinLength: 11}); codeOf(err) != "password_policy_invalid" {
		t.Fatalf("11: want password_policy_invalid, got %v", err)
	}
	if _, err := s.Save(ctx, actor, Update{MinLength: 65}); codeOf(err) != "password_policy_invalid" {
		t.Fatalf("65: want password_policy_invalid, got %v", err)
	}
	v, err = s.Save(ctx, actor, Update{MinLength: 16, RequireLettersAndNumbers: true, Revision: 0})
	if err != nil || v.Revision != 1 || v.MinLength != 16 || !v.RequireLettersAndNumbers {
		t.Fatalf("first save: %+v %v", v, err)
	}
	if _, err := s.Save(ctx, actor, Update{MinLength: 20, Revision: 0}); codeOf(err) != "password_policy_changed" {
		t.Fatalf("stale revision: want password_policy_changed, got %v", err)
	}
	p, err := Load(ctx, sqlc.New(pool))
	if err != nil || p.MinLength != 16 || !p.RequireLettersAndNumbers {
		t.Fatalf("load: %+v %v", p, err)
	}
	var n int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM audit_logs WHERE action='server.password_policy_updated' AND actor_user_id=$1", actor).Scan(&n); err != nil || n != 1 {
		t.Fatalf("audit rows = %d, %v", n, err)
	}
}
