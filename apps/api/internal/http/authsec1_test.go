package http

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"testing"

	openapi_types "github.com/oapi-codegen/runtime/types"

	"github.com/tunnexio/tunnex/apps/api/internal/api"
	"github.com/tunnexio/tunnex/apps/api/internal/apierr"
	"github.com/tunnexio/tunnex/apps/api/internal/auth"
	"github.com/tunnexio/tunnex/apps/api/internal/session"
)

// AUTH-SEC-1 D1: password sign-in stops answering guesses once the failure budget of an account and
// address, or of an address, is spent.
func TestAUTHSEC1FailedSignInsAreLimited(t *testing.T) {
	f := newRBAC0Fixture(t, false)
	f.server.auth = auth.NewService(f.pool, rbac0Mailer{}, "https://rbac0.test", f.store, slog.New(slog.NewTextHandler(io.Discard, nil)))
	from := func(address string) context.Context {
		return context.WithValue(f.ctx, requestTransportKey{}, requestTransportState{secure: true, clientAddr: netip.MustParseAddr(address)})
	}
	login := func(address, email, pw string) error {
		_, err := f.server.Login(from(address), api.LoginRequestObject{Body: &api.LoginJSONRequestBody{Email: openapi_types.Email(email), Password: pw}})
		return err
	}
	const attacker, office, elsewhere = "203.0.113.50", "198.51.100.7", "192.0.2.9"

	for i := 0; i < session.SignInPairFailureLimit; i++ {
		if err := login(attacker, f.ownerA.Email, "guess-number-wrong"); mfaHandlerErrorCode(err) != "invalid_credentials" {
			t.Fatalf("guess %d: %v", i+1, err)
		}
	}
	// The budget is spent: even the right password is not looked at from that address.
	err := login(attacker, f.ownerA.Email, rbac0Password)
	var refused *apierr.Error
	if !errors.As(err, &refused) || refused.Status != 429 || refused.Code != "sign_in_rate_limited" || refused.RetryAfter < 1 || refused.RetryAfter > int(session.SignInFailureWindow.Seconds()) {
		t.Fatalf("after the budget: %#v", err)
	}
	if refused.Message != "Too many failed sign-ins. Try again in 15 minutes." {
		t.Fatalf("message: %q", refused.Message)
	}
	// The owner is not locked out: the right password from their own address signs in.
	if err = login(office, f.ownerA.Email, rbac0Password); err != nil {
		t.Fatalf("the owner was locked out by someone else's guesses: %v", err)
	}
	// Another account from the attacker's address is still below the address budget.
	if err = login(attacker, f.adminA.Email, rbac0Password); err != nil {
		t.Fatalf("another account from that address: %v", err)
	}

	// A person who mistypes and then gets it right starts again from zero.
	for i := 0; i < session.SignInPairFailureLimit-1; i++ {
		if err = login(office, f.memberA.Email, "typo-typo-typo"); mfaHandlerErrorCode(err) != "invalid_credentials" {
			t.Fatal(err)
		}
	}
	if err = login(office, f.memberA.Email, rbac0Password); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < session.SignInPairFailureLimit-1; i++ {
		if err = login(office, f.memberA.Email, "typo-typo-typo"); mfaHandlerErrorCode(err) != "invalid_credentials" {
			t.Fatalf("a successful sign-in did not clear the failures: %v", err)
		}
	}

	// An email with no account is answered exactly like one with an account, before and after the limit.
	for i := 0; i < session.SignInPairFailureLimit; i++ {
		if err = login(elsewhere, "nobody@authsec1.test", "whatever-password"); mfaHandlerErrorCode(err) != "invalid_credentials" {
			t.Fatalf("unknown email, guess %d: %v", i+1, err)
		}
	}
	if err = login(elsewhere, "nobody@authsec1.test", "whatever-password"); mfaHandlerErrorCode(err) != "sign_in_rate_limited" {
		t.Fatalf("unknown email after the budget: %v", err)
	}

	// Many emails from one address: the address budget stops it for every email, real or not.
	const sprayer = "203.0.113.99"
	for i := 0; i < session.SignInAddressFailureLimit; i++ {
		email := "spray-" + string(rune('a'+i%26)) + string(rune('a'+i/26)) + "@authsec1.test"
		if err = login(sprayer, email, "Winter2026!!"); mfaHandlerErrorCode(err) != "invalid_credentials" {
			t.Fatalf("spray %d: %v", i+1, err)
		}
	}
	if err = login(sprayer, f.plainA.Email, rbac0Password); mfaHandlerErrorCode(err) != "sign_in_rate_limited" {
		t.Fatalf("the address budget did not stop a real account: %v", err)
	}
	if err = login(office, f.plainA.Email, rbac0Password); err != nil {
		t.Fatalf("that account from its own address: %v", err)
	}
}
