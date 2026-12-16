package nodes

import (
	"context"
	"crypto/rand"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tunnexio/tunnex/apps/api/db/sqlc"
	"github.com/tunnexio/tunnex/apps/api/internal/agentca"
	"github.com/tunnexio/tunnex/apps/api/internal/apierr"
	"github.com/tunnexio/tunnex/apps/api/internal/crypto"
	"github.com/tunnexio/tunnex/apps/api/internal/licence"
)

// ⛔ LIC-UX-1, PROVEN ON A REAL DATABASE: a deployment whose trial expired enrols its first gateway (as a
// keyless Community install would) and is refused the second, with the Community limit named.
//
// The count is deployment-wide, so every live node is revoked INSIDE the rolled-back transaction first:
// the test then owns the whole count and cannot be confused by rows other tests left behind.
func TestExpiredTrialEnrolsUpToTheCommunityCeiling(t *testing.T) {
	dsn := os.Getenv("TUNNEX_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set TUNNEX_TEST_DATABASE_URL to run this integration test")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer pool.Close()
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	q := sqlc.New(tx)
	if _, err := tx.Exec(ctx, "DELETE FROM platform_secrets WHERE name = 'agent_ca'"); err != nil {
		t.Fatalf("clear test CA: %v", err)
	}
	if _, err := tx.Exec(ctx, "UPDATE nodes SET revoked_at = now() WHERE revoked_at IS NULL"); err != nil {
		t.Fatalf("empty the live count: %v", err)
	}

	org, actor := uuid.New(), uuid.New()
	if _, err := tx.Exec(ctx, "INSERT INTO organizations (id,name,slug) VALUES ($1,$2,$3)", org, "O", "lx-"+org.String()); err != nil {
		t.Fatalf("org: %v", err)
	}
	if _, err := tx.Exec(ctx, "INSERT INTO users (id,email,name) VALUES ($1,$2,$3)", actor, "lx-"+actor.String()+"@t", "A"); err != nil {
		t.Fatalf("actor: %v", err)
	}
	key := make([]byte, crypto.KeySize)
	_, _ = rand.Read(key)
	sealer, _ := crypto.NewSealer(key)
	ca, _, err := agentca.LoadOrCreate(ctx, q, sealer)
	if err != nil {
		t.Fatalf("ca: %v", err)
	}
	svc := (&Service{q: q, ca: ca, sealer: sealer}).WithLicence(
		licence.NewTestManager("trial", time.Now().Add(-time.Hour)))

	// The first gateway: Community allows one, so an expired trial must too. Before LIC-UX-1 this was
	// refused with licence_expired.
	raw, err := svc.IssueJoinToken(ctx, actor, org, "gw-1", "")
	if err != nil {
		t.Fatalf("⛔ an expired trial could not mint a token for its first gateway: %v", err)
	}
	if _, err := svc.Enroll(ctx, raw, genCSR(t, "gw-1"), "gw-1", "0.1.0"); err != nil {
		t.Fatalf("⛔ an expired trial could not enrol its first gateway: %v", err)
	}

	// The second: past Community's ceiling of 1, refused with the code the console already handles.
	_, err = svc.IssueJoinToken(ctx, actor, org, "gw-2", "")
	var ae *apierr.Error
	if !errors.As(err, &ae) || ae.Status != 403 || ae.Code != "gateway_limit_reached" {
		t.Fatalf("second gateway after expiry: want 403 gateway_limit_reached, got %v", err)
	}
	for _, want := range []string{"free Community limit of 1 gateway", "1 is already enrolled", "keeps working"} {
		if !strings.Contains(ae.Message, want) {
			t.Errorf("the refusal never says %q:\n%s", want, ae.Message)
		}
	}
}
