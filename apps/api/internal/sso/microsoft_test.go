package sso

import (
	"context"
	"testing"
)

// SSO-SEC-1 D1, D6. This test used to assert that the `email` claim is used and counts as verified. That
// claim is free text set by the tenant administrator: it is now only the hint, never the identity.
func TestMicrosoftNormalizer(t *testing.T) {
	// The sign-in name is the email; `oid` is the subject; a different `email` claim is only the hint.
	id, err := microsoftNormalizer(RawClaims{Sub: "pairwise", Oid: "object-id", PreferredUsername: "Bob@Corp.COM", Email: "Victim@Other.com", Name: "B"})
	if err != nil || id.Email != "bob@corp.com" || !id.EmailVerified || id.AltEmail != "victim@other.com" || id.Subject != "object-id" {
		t.Fatalf("sign-in name case: %+v err=%v", id, err)
	}
	// `email` equal to the sign-in name adds nothing.
	id, err = microsoftNormalizer(RawClaims{Sub: "s", PreferredUsername: "a@x.com", Email: "A@x.com"})
	if err != nil || id.AltEmail != "" || id.Subject != "s" {
		t.Fatalf("same email: %+v err=%v", id, err)
	}
	// No usable sign-in name: refused, even when an `email` claim is present.
	for _, name := range []string{"", "not-an-email", "x_y.com#EXT#@tenant.onmicrosoft.com", "@x.com", "a@"} {
		if _, err := microsoftNormalizer(RawClaims{Sub: "s", PreferredUsername: name, Email: "a@x.com"}); err == nil {
			t.Fatalf("sign-in name %q accepted", name)
		}
	}
	// No identifier at all: refused.
	if _, err := microsoftNormalizer(RawClaims{PreferredUsername: "a@x.com"}); err == nil {
		t.Fatal("identity without oid or sub accepted")
	}
}

func TestNewMicrosoftRejectsSharedTenant(t *testing.T) {
	for _, tid := range []string{"", "common", "organizations", "consumers"} {
		if _, err := NewMicrosoft(context.Background(), tid, "cid", "secret", "http://cb"); err == nil {
			t.Errorf("tenant %q: expected rejection (B2B requires a pinned tenant)", tid)
		}
	}
}

// TestSSOFlowRejectsWrongIssuer proves exact-issuer validation — the mechanism
// behind Microsoft tenant pinning: a token whose `iss` is a different tenant
// than the one configured/discovered is rejected.
func TestSSOFlowRejectsWrongIssuer(t *testing.T) {
	h := newFlowHarness(t)
	state, nonce := h.start(t)
	// Same signing key + audience, but claim to be a DIFFERENT issuer (tenant).
	h.idp.mint(h.idp.key, map[string]any{
		"iss": "https://login.microsoftonline.com/some-other-tenant/v2.0",
		"sub": "s", "email": "wrong@example.com", "email_verified": true, "nonce": nonce,
	})
	if _, err := h.callback("google", "code", state); code(err) != "sso_verification_failed" {
		t.Fatalf("wrong issuer/tenant: want sso_verification_failed, got %v", err)
	}
}
