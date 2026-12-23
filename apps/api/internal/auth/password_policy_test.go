package auth

import (
	"context"
	"io"
	"log/slog"
	"os"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tunnexio/tunnex/apps/api/db/sqlc"
)

func testDSN(t *testing.T) string {
	t.Helper()
	dsn := os.Getenv("TUNNEX_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set TUNNEX_TEST_DATABASE_URL to run this integration test")
	}
	return dsn
}

// txAuth is newTestAuth with the transaction exposed, so a test can save a
// policy that is rolled back with everything else.
func txAuth(t *testing.T) (*Service, pgx.Tx, context.Context) {
	t.Helper()
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback(ctx) })
	svc := &Service{q: sqlc.New(tx), mailer: &captureMailer{}, baseURL: "http://x", logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	return svc, tx, ctx
}

// PWD-POL-1 D5: signup and change follow the always-on rules and the saved policy.
func TestPasswordPolicyAppliesToSignupAndChange(t *testing.T) {
	svc, tx, ctx := txAuth(t)

	refused := map[string]string{
		"password1234":       "asha-" + uuid.NewString()[:8] + "@t.local", // common
		"short pass":         "asha-" + uuid.NewString()[:8] + "@t.local", // 10 characters
		"river-asha-lantern": "asha@t.local",                              // the email name
	}
	for pw, email := range refused {
		if err := svc.Signup(ctx, email, "Asha Rao", pw); codeOf(err) != "weak_password" {
			t.Fatalf("signup %q: want weak_password, got %v", pw, err)
		}
	}

	if _, err := tx.Exec(ctx, "DELETE FROM password_policy"); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, "INSERT INTO password_policy(revision,min_length,require_letters_and_numbers) VALUES(1,16,true)"); err != nil {
		t.Fatal(err)
	}
	if err := svc.Signup(ctx, "pol2-"+uuid.NewString()[:8]+"@t.local", "Pol User", "lantern-river-q"); codeOf(err) != "weak_password" {
		t.Fatalf("15 characters under a 16 minimum: want weak_password, got %v", err)
	}
	if err := svc.Signup(ctx, "pol3-"+uuid.NewString()[:8]+"@t.local", "Pol User", "lantern-river-quiet"); codeOf(err) != "weak_password" {
		t.Fatalf("no digit with letters-and-numbers on: want weak_password, got %v", err)
	}
	email := "pol-" + uuid.NewString()[:8] + "@t.local"
	if err := svc.Signup(ctx, email, "Pol User", "lantern-river-q7"); err != nil {
		t.Fatalf("16 characters with a digit: %v", err)
	}

	// Change: checked against the account's own name ("user").
	u, err := svc.q.GetUserByEmail(ctx, email)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.ChangePassword(ctx, u.ID, "lantern-river-q7", "pol-user-lantern-9"); codeOf(err) != "weak_password" {
		t.Fatalf("change to a password with the name: want weak_password, got %v", err)
	}
	if err := svc.ChangePassword(ctx, u.ID, "lantern-river-q7", "copper-kettle-moon-42"); err != nil {
		t.Fatalf("change to an acceptable password: %v", err)
	}
}

// PWD-POL-1 D6: a refused password leaves the reset link usable. Runs on a real
// pool so withTx commits and rolls back the way production does.
func TestRefusedResetPasswordKeepsTheLink(t *testing.T) {
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	mailer := &captureMailer{}
	svc := &Service{pool: pool, q: sqlc.New(pool), mailer: mailer, baseURL: "http://x", logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	local := "resetkeep" + uuid.NewString()[:8]
	email := local + "@t.local"
	if err := svc.Signup(ctx, email, "Reset Keep", "copper-kettle-moon-42"); err != nil {
		t.Fatalf("signup: %v", err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), "UPDATE users SET deleted_at=now() WHERE email=$1", email)
	})
	if err := svc.RequestPasswordReset(ctx, email); err != nil {
		t.Fatalf("reset request: %v", err)
	}
	tok := mailer.lastToken()

	// Refused before the link is touched (common password).
	if err := svc.ResetPassword(ctx, tok, "password1234"); codeOf(err) != "weak_password" {
		t.Fatalf("common: want weak_password, got %v", err)
	}
	// Refused inside the transaction (contains the email name); must roll back.
	if err := svc.ResetPassword(ctx, tok, local+"-lantern-7"); codeOf(err) != "weak_password" {
		t.Fatalf("email name: want weak_password, got %v", err)
	}
	if err := svc.ResetPassword(ctx, tok, "amber-harbour-tide-88"); err != nil {
		t.Fatalf("reset with the same link after refusals: %v", err)
	}
	if _, err := svc.Authenticate(ctx, email, "amber-harbour-tide-88"); err != nil {
		t.Fatalf("login with the new password: %v", err)
	}
}
