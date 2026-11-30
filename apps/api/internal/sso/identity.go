// Package sso implements SSO/OIDC login. It exists only in the enterprise build
// (`-tags enterprise`); the open build ships stub handlers that return a clean
// edition_required envelope.
//
// The design is a provider ABSTRACTION: Google is the first registration, and
// Microsoft (S2.4) is expected to be config + a small adapter, not a second
// implementation. The claims-normalization seam (Identity) is where every
// provider's token maps into one internal shape.
package sso

import "time"

// Identity is the normalized result of a verified SSO login — the single shape
// downstream code consumes regardless of provider.
type Identity struct {
	Provider string
	Subject  string // stable IdP user id: the OIDC "sub", or Entra's "oid" (SSO-SEC-1 D1)
	Issuer   string // issuer of the verified ID token; part of the identity's namespace
	Email    string
	// AltEmail is an email the provider states but does not vouch for (Entra's free-text `email`).
	// SSO-SEC-1 D6: it may only help find an existing account. Nothing is created from it.
	AltEmail      string
	EmailVerified bool
	Name          string
	// MFAVerifiedAt comes only from signed, verified ID-token authentication claims.
	MFAVerifiedAt time.Time
}
