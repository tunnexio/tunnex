package sso

import (
	"context"
	"errors"
	"strings"

	"github.com/coreos/go-oidc/v3/oidc"

	"github.com/tunnexio/tunnex/apps/api/internal/apierr"
)

// NewMicrosoft registers Microsoft Entra ID, with the organization's tenant
// PINNED. Entra's issuer is tenant-specific
// (https://login.microsoftonline.com/{tid}/v2.0), so pinning the tenant makes
// go-oidc's exact-issuer check reject tokens minted for any other tenant — the
// correct posture for a B2B product (multi-tenant `common`/`organizations`
// endpoints are intentionally refused: they'd defeat issuer validation).
func NewMicrosoft(ctx context.Context, tenantID, clientID, clientSecret, redirectURL string) (Provider, error) {
	tenantID, err := RequireMicrosoftTenant(tenantID)
	if err != nil {
		return nil, err
	}
	issuer := "https://login.microsoftonline.com/" + tenantID + "/v2.0"
	return NewOIDCProvider(ctx, "microsoft", issuer, clientID, clientSecret, redirectURL,
		[]string{oidc.ScopeOpenID, "email", "profile"}, microsoftNormalizer)
}

// RequireMicrosoftTenant returns the trimmed tenant ID, or refuses an empty one and the shared endpoints
// (`common`, `organizations`, `consumers`) with sso_tenant_required. It is the one statement of the rule:
// sign-in applies it (NewMicrosoft) and so does saving the configuration (SSO-UX-1 D5), so a configuration
// that can never sign anybody in is refused where the administrator typed it.
func RequireMicrosoftTenant(tenantID string) (string, error) {
	tenantID = strings.TrimSpace(tenantID)
	switch strings.ToLower(tenantID) {
	case "", "common", "organizations", "consumers":
		return "", apierr.BadRequest("sso_tenant_required",
			"Microsoft SSO requires your organization's Entra tenant ID; shared endpoints are not supported")
	}
	return tenantID, nil
}

// microsoftNormalizer maps Entra's claims (SSO-SEC-1 D1, D6).
//
// Email is `preferred_username`, the sign-in name. Entra accepts a sign-in name only in a domain the
// tenant has proved it owns (or its own onmicrosoft.com domain), and a guest's is the address the guest
// authenticated with at home, so the tenant administrator cannot point it at another company's mailbox.
//
// ⛔ The `email` claim is free text the tenant administrator sets. It is NEVER the identity's email and
// never verified. It is carried as AltEmail only so an account made from it before SSO-SEC-1 is found.
//
// Subject is `oid`, the directory object id: the same for every application of the tenant, where `sub`
// differs per application and would unbind everyone when the client is replaced.
func microsoftNormalizer(r RawClaims) (Identity, error) {
	name := strings.ToLower(strings.TrimSpace(r.PreferredUsername))
	if at := strings.LastIndex(name, "@"); at <= 0 || at == len(name)-1 || strings.ContainsAny(name, " \t#") {
		return Identity{}, errors.New("microsoft id_token has no usable preferred_username")
	}
	subject := strings.TrimSpace(r.Oid)
	if subject == "" {
		subject = strings.TrimSpace(r.Sub)
	}
	if subject == "" {
		return Identity{}, errors.New("microsoft id_token has no oid or sub")
	}
	alt := strings.ToLower(strings.TrimSpace(r.Email))
	if alt == name || !strings.Contains(alt, "@") {
		alt = ""
	}
	return Identity{
		Subject:       subject,
		Email:         name,
		EmailVerified: true, // the sign-in name's domain is verified by the pinned tenant
		AltEmail:      alt,
		Name:          r.Name,
	}, nil
}
