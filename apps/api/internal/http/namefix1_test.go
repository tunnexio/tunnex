package http

import (
	"net/http"
	"testing"

	"github.com/google/uuid"

	"github.com/tunnexio/tunnex/apps/api/db/sqlc"
	"github.com/tunnexio/tunnex/apps/api/internal/api"
	"github.com/tunnexio/tunnex/apps/api/internal/authctx"
	"github.com/tunnexio/tunnex/apps/api/internal/session"
)

// NAME-FIX-1 D1: the login response carries the name stored on the user row.
func TestNameFix1AuthUserCarriesName(t *testing.T) {
	got := authUser(sqlc.User{ID: uuid.New(), Email: "rajan@gmail.com", Name: "Shawn"})
	if got.Name == nil || *got.Name != "Shawn" {
		t.Fatalf("authUser name = %v, want Shawn", got.Name)
	}
}

// NAME-FIX-1: the founder's case end to end. An invitation to rajan@… is accepted with the name "Shawn";
// the session the console rehydrates from (/auth/me through SessionAuth) must say Shawn.
func TestNameFix1CurrentUserReturnsTheNameChosenAtInviteAccept(t *testing.T) {
	f := newRBAC0Fixture(t, false)
	email := "rajan-" + uuid.NewString()[:8] + "@gmail.test"
	token, err := f.server.invites.Create(f.ctx, f.ownerA.ID, f.orgA, email, "member")
	if err != nil {
		t.Fatalf("create invite: %v", err)
	}
	uid, _, err := f.server.invites.Accept(f.ctx, token, "Shawn", "name-fix-correct-horse-77", uuid.Nil)
	if err != nil {
		t.Fatalf("accept: %v", err)
	}
	user, err := f.q.GetUserByID(f.ctx, uid)
	if err != nil {
		t.Fatal(err)
	}
	if user.Name != "Shawn" {
		t.Fatalf("stored name = %q, want Shawn", user.Name)
	}

	sess, err := f.store.CreateWithAuthority(f.ctx, uid, authctx.AuthLocalPassword, user.AppAuthEpoch)
	if err != nil {
		t.Fatal(err)
	}
	r, _ := http.NewRequestWithContext(f.ctx, http.MethodGet, "/api/v1/auth/me", nil)
	r.AddCookie(&http.Cookie{Name: session.CookieName, Value: sess.ID})
	p := SessionAuth(f.store, f.q)(r)
	if p == nil {
		t.Fatal("session did not resolve")
	}
	if p.Name != "Shawn" {
		t.Fatalf("principal name = %q, want Shawn", p.Name)
	}
	out, err := f.server.CurrentUser(authctx.WithPrincipal(f.ctx, p), api.CurrentUserRequestObject{})
	if err != nil {
		t.Fatal(err)
	}
	body := out.(api.CurrentUser200JSONResponse).Body
	if body.Name == nil || *body.Name != "Shawn" {
		t.Fatalf("/auth/me name = %v, want Shawn", body.Name)
	}
	if string(body.Email) != email {
		t.Fatalf("/auth/me email = %q, want %q", body.Email, email)
	}
}
