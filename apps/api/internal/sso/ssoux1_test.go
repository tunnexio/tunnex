package sso

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tunnexio/tunnex/apps/api/db/sqlc"
	"github.com/tunnexio/tunnex/apps/api/internal/apierr"
	"github.com/tunnexio/tunnex/apps/api/internal/crypto"
)

// SSO-UX-1 D5, D6 and the service half of D11.

func ssoUX1Refused(err error, status int, code string) bool {
	var ae *apierr.Error
	return errors.As(err, &ae) && ae.Status == status && ae.Code == code
}

// D5: the tenant rule sign-in applies is one function, used at save too.
func TestSSOUX1MicrosoftTenantRule(t *testing.T) {
	for _, tenant := range []string{"", "   ", "common", "Common", "organizations", "ORGANIZATIONS", "consumers", " consumers "} {
		if _, err := RequireMicrosoftTenant(tenant); !ssoUX1Refused(err, 400, "sso_tenant_required") {
			t.Errorf("tenant %q: want 400 sso_tenant_required, got %v", tenant, err)
		}
	}
	got, err := RequireMicrosoftTenant("  8d2f6c1e-0000-4000-8000-000000000001 ")
	if err != nil || got != "8d2f6c1e-0000-4000-8000-000000000001" {
		t.Fatalf("a tenant ID must be accepted and trimmed, got %q err=%v", got, err)
	}
	// Sign-in still refuses through the same rule, before any discovery request.
	if _, err = NewMicrosoft(context.Background(), "organizations", "client", "secret", "http://app/cb"); !ssoUX1Refused(err, 400, "sso_tenant_required") {
		t.Fatalf("sign-in with a shared endpoint: want 400 sso_tenant_required, got %v", err)
	}
}

// D5: a Microsoft configuration without its own tenant is refused when it is saved. The refusal comes
// before anything is sealed or written, so it needs no database.
func TestSSOUX1SetRefusesMicrosoftWithoutTenant(t *testing.T) {
	key := make([]byte, crypto.KeySize)
	_, _ = rand.Read(key)
	configs := newConfigService(nil, newSealer(t, key))
	for _, tenant := range []string{"", "  ", "common", "Organizations", "consumers"} {
		err := configs.Set(context.Background(), uuid.New(), uuid.New(), "microsoft", "client", "secret", tenant, true, nil)
		if !ssoUX1Refused(err, 400, "sso_tenant_required") {
			t.Errorf("tenant %q: want 400 sso_tenant_required, got %v", tenant, err)
		}
	}
	// A client ID of spaces is no client ID.
	err := configs.Set(context.Background(), uuid.New(), uuid.New(), "google", "   ", "secret", "", true, nil)
	if !ssoUX1Refused(err, 400, "invalid_request") {
		t.Errorf("blank client ID: want 400 invalid_request, got %v", err)
	}
}

// D5: the tenant rule belongs to a configuration that is saved as ENABLED. A Microsoft configuration
// stored before this rule, with no tenant, must still be something an administrator can turn off, so a
// save with enabled=false and no tenant passes the rule. A shared endpoint typed in is still refused,
// enabled or not: it is never a tenant.
func TestSSOUX1TenantRuleAppliesToAnEnabledSave(t *testing.T) {
	for _, tenant := range []string{"", "common", "Organizations", "consumers"} {
		if _, err := microsoftTenantForSave(tenant, true); !ssoUX1Refused(err, 400, "sso_tenant_required") {
			t.Errorf("enabled, tenant %q: want 400 sso_tenant_required, got %v", tenant, err)
		}
	}
	got, err := microsoftTenantForSave("", false)
	if err != nil || got != "" {
		t.Fatalf("disabled with no tenant must be accepted, got %q err=%v", got, err)
	}
	for _, tenant := range []string{"common", "Organizations", "consumers"} {
		if _, err = microsoftTenantForSave(tenant, false); !ssoUX1Refused(err, 400, "sso_tenant_required") {
			t.Errorf("disabled, tenant %q: want 400 sso_tenant_required, got %v", tenant, err)
		}
	}
	if got, err = microsoftTenantForSave("tenant-guid", false); err != nil || got != "tenant-guid" {
		t.Fatalf("disabled with a tenant: got %q err=%v", got, err)
	}
	if got, err = microsoftTenantForSave("tenant-guid", true); err != nil || got != "tenant-guid" {
		t.Fatalf("enabled with a tenant: got %q err=%v", got, err)
	}
}

type ssoUX1ConfigHarness struct {
	ctx        context.Context
	tx         pgx.Tx
	configs    *ConfigService
	sealer     *crypto.Sealer
	org, actor uuid.UUID
}

func newSSOUX1ConfigHarness(t *testing.T) *ssoUX1ConfigHarness {
	t.Helper()
	dsn := os.Getenv("TUNNEX_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set TUNNEX_TEST_DATABASE_URL to run this integration test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	t.Cleanup(cancel)
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(pool.Close)
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	t.Cleanup(func() { _ = tx.Rollback(context.Background()) })
	org, actor := uuid.New(), uuid.New()
	if _, err = tx.Exec(ctx, "INSERT INTO organizations (id,name,slug) VALUES ($1,'O',$2)", org, "ssoux1-"+org.String()); err != nil {
		t.Fatalf("org: %v", err)
	}
	if _, err = tx.Exec(ctx, "INSERT INTO users (id,email,name) VALUES ($1,$2,'Actor')", actor, actor.String()+"@t.local"); err != nil {
		t.Fatalf("actor: %v", err)
	}
	key := make([]byte, crypto.KeySize)
	_, _ = rand.Read(key)
	sealer := newSealer(t, key)
	return &ssoUX1ConfigHarness{ctx: ctx, tx: tx, configs: newConfigService(sqlc.New(tx), sealer), sealer: sealer, org: org, actor: actor}
}

// auditFingerprints returns the secret_fingerprint of every sso.config_updated row, oldest first.
func (h *ssoUX1ConfigHarness) auditFingerprints(t *testing.T) []string {
	t.Helper()
	rows, err := h.tx.Query(h.ctx, "SELECT metadata FROM audit_logs WHERE org_id=$1 AND action='sso.config_updated' ORDER BY id", h.org)
	if err != nil {
		t.Fatalf("audit query: %v", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var raw []byte
		if err = rows.Scan(&raw); err != nil {
			t.Fatal(err)
		}
		var meta struct {
			Fingerprint string `json:"secret_fingerprint"`
		}
		if err = json.Unmarshal(raw, &meta); err != nil {
			t.Fatal(err)
		}
		out = append(out, meta.Fingerprint)
	}
	return out
}

// D5: the client ID and the tenant are stored without surrounding spaces.
func TestSSOUX1SetTrimsClientAndTenant(t *testing.T) {
	h := newSSOUX1ConfigHarness(t)
	if err := h.configs.Set(h.ctx, h.actor, h.org, "microsoft", "  client-1\t", "secret", " tenant-guid \n", true, nil); err != nil {
		t.Fatalf("set: %v", err)
	}
	view, err := h.configs.View(h.ctx, h.org, "microsoft")
	if err != nil {
		t.Fatal(err)
	}
	if view.ClientID != "client-1" || view.TenantID != "tenant-guid" {
		t.Fatalf("stored client %q tenant %q, want them trimmed", view.ClientID, view.TenantID)
	}
}

// D5: a configuration stored before the rule, with no tenant, can be turned off, and cannot be turned
// back on without its tenant.
func TestSSOUX1MicrosoftWithoutTenantCanBeDisabled(t *testing.T) {
	h := newSSOUX1ConfigHarness(t)
	// What an older version stored: enabled, no tenant.
	if _, err := h.tx.Exec(h.ctx, "INSERT INTO sso_configs (org_id,provider,client_id,client_secret_sealed,secret_fingerprint,enabled) VALUES ($1,'microsoft','client-1',$2,'fp',true)", h.org, []byte("sealed")); err != nil {
		t.Fatalf("seed: %v", err)
	}
	if err := h.configs.Set(h.ctx, h.actor, h.org, "microsoft", "client-1", "", "", false, nil); err != nil {
		t.Fatalf("disabling a configuration with no tenant: %v", err)
	}
	view, err := h.configs.View(h.ctx, h.org, "microsoft")
	if err != nil || view.Enabled || view.TenantID != "" {
		t.Fatalf("want disabled with no tenant, got %+v err=%v", view, err)
	}
	if err = h.configs.Set(h.ctx, h.actor, h.org, "microsoft", "client-1", "", "", true, nil); !ssoUX1Refused(err, 400, "sso_tenant_required") {
		t.Fatalf("enabling without a tenant: want 400 sso_tenant_required, got %v", err)
	}
}

// D6: a save without a secret keeps the stored secret and its fingerprint and changes everything else.
func TestSSOUX1SetWithoutSecretKeepsTheStoredSecret(t *testing.T) {
	h := newSSOUX1ConfigHarness(t)
	const secret = "the-first-and-only-secret"
	if err := h.configs.Set(h.ctx, h.actor, h.org, "google", "client-1", secret, "", true, []string{"example.com"}); err != nil {
		t.Fatalf("first save: %v", err)
	}
	var sealedBefore []byte
	if err := h.tx.QueryRow(h.ctx, "SELECT client_secret_sealed FROM sso_configs WHERE org_id=$1 AND provider='google'", h.org).Scan(&sealedBefore); err != nil {
		t.Fatal(err)
	}

	// Disable, change the client ID and the domain list, and send no secret.
	if err := h.configs.Set(h.ctx, h.actor, h.org, "google", "client-2", "", "", false, []string{"example.org"}); err != nil {
		t.Fatalf("save without a secret: %v", err)
	}
	got, err := h.configs.Get(h.ctx, h.org, "google")
	if err != nil {
		t.Fatal(err)
	}
	if got.ClientSecret != secret {
		t.Fatalf("the stored secret changed to %q", got.ClientSecret)
	}
	if got.ClientID != "client-2" || got.Enabled || len(got.AllowedDomains) != 1 || got.AllowedDomains[0] != "example.org" {
		t.Fatalf("the other fields were not saved: %+v", got)
	}
	var sealedAfter []byte
	if err = h.tx.QueryRow(h.ctx, "SELECT client_secret_sealed FROM sso_configs WHERE org_id=$1 AND provider='google'", h.org).Scan(&sealedAfter); err != nil {
		t.Fatal(err)
	}
	if string(sealedBefore) != string(sealedAfter) {
		t.Fatal("the sealed secret was rewritten by a save that carried no secret")
	}
	want := h.sealer.Fingerprint([]byte(secret))
	view, err := h.configs.View(h.ctx, h.org, "google")
	if err != nil || view.SecretFingerprint != want {
		t.Fatalf("fingerprint %q, want %q (err %v)", view.SecretFingerprint, want, err)
	}
	// Both saves are audited, and the second states the same fingerprint, not an empty or new one.
	prints := h.auditFingerprints(t)
	if len(prints) != 2 || prints[0] != want || prints[1] != want {
		t.Fatalf("audit fingerprints %v, want two rows of %q", prints, want)
	}

	// A new secret still replaces the stored one.
	if err = h.configs.Set(h.ctx, h.actor, h.org, "google", "client-2", "a-second-secret", "", true, nil); err != nil {
		t.Fatal(err)
	}
	if got, err = h.configs.Get(h.ctx, h.org, "google"); err != nil || got.ClientSecret != "a-second-secret" {
		t.Fatalf("replacing the secret: %+v err=%v", got, err)
	}
}

// D6: there is nothing to keep on a first save, so it is refused and nothing is written.
func TestSSOUX1FirstSetWithoutSecretIsRefused(t *testing.T) {
	h := newSSOUX1ConfigHarness(t)
	err := h.configs.Set(h.ctx, h.actor, h.org, "google", "client-1", "", "", true, nil)
	if !ssoUX1Refused(err, 400, "sso_secret_required") {
		t.Fatalf("want 400 sso_secret_required, got %v", err)
	}
	if _, err = h.configs.View(h.ctx, h.org, "google"); !ssoUX1Refused(err, 404, "sso_not_configured") {
		t.Fatalf("a refused save wrote a configuration: %v", err)
	}
	if prints := h.auditFingerprints(t); len(prints) != 0 {
		t.Fatalf("a refused save was audited: %v", prints)
	}
	// Another organization's secret is not something to keep.
	other := uuid.New()
	if _, err = h.tx.Exec(h.ctx, "INSERT INTO organizations (id,name,slug) VALUES ($1,'P',$2)", other, "ssoux1-"+other.String()); err != nil {
		t.Fatal(err)
	}
	if err = h.configs.Set(h.ctx, h.actor, other, "google", "client-1", "their-secret", "", true, nil); err != nil {
		t.Fatal(err)
	}
	if err = h.configs.Set(h.ctx, h.actor, h.org, "google", "client-1", "", "", true, nil); !ssoUX1Refused(err, 400, "sso_secret_required") {
		t.Fatalf("a save without a secret used another organization's row: %v", err)
	}
	// The same provider's other row of this organization is not either.
	if err = h.configs.Set(h.ctx, h.actor, h.org, "microsoft", "client-1", "", "tenant-guid", true, nil); !ssoUX1Refused(err, 400, "sso_secret_required") {
		t.Fatalf("microsoft first save without a secret: %v", err)
	}
}

// D11: an email the provider has not verified is its own refusal, not a failed verification.
func TestSSOUX1CustomNormalizerNamesAnUnverifiedEmail(t *testing.T) {
	_, err := customNormalizer(RawClaims{Sub: "subject", Email: "a@example.com"})
	if !errors.Is(err, ErrEmailUnverified) {
		t.Fatalf("unverified email: want ErrEmailUnverified, got %v", err)
	}
	// A missing subject or email is still a failed verification.
	for _, claims := range []RawClaims{{Email: "a@example.com", EmailVerified: true}, {Sub: "subject", EmailVerified: true}, {Sub: "subject"}} {
		if _, err = customNormalizer(claims); err == nil || errors.Is(err, ErrEmailUnverified) {
			t.Fatalf("claims %+v: want a plain refusal, got %v", claims, err)
		}
	}
}

func TestSSOUX1ConnectionExchangeErrorCode(t *testing.T) {
	if err := connectionExchangeError(fmt.Errorf("normalize: %w", ErrEmailUnverified)); !ssoUX1Refused(err, 403, "idp_email_unverified") {
		t.Fatalf("unverified email: got %v", err)
	}
	err := connectionExchangeError(errors.New("verify id_token: signature from https://issuer.example"))
	if !ssoUX1Refused(err, 401, "sso_verification_failed") {
		t.Fatalf("any other exchange failure: got %v", err)
	}
	if strings.Contains(err.Error(), "issuer.example") {
		t.Fatal("the provider's error text reached the answer")
	}
}

// D11 end to end for a connection: the fake provider signs a token whose email is not verified.
func TestSSOUX1ConnectionSignInWithUnverifiedEmail(t *testing.T) {
	h := newFlowHarness(t)
	connection := uuid.New()
	if _, err := h.tx.Exec(h.ctx, `INSERT INTO sso_connections(id,org_id,name,provider,issuer_url,client_id,client_secret_sealed,enabled,revision,tested_revision) VALUES($1,$2,'Company','oidc',$3,'test-client','test',true,1,1)`, connection, h.org, h.idp.issuer()); err != nil {
		t.Fatal(err)
	}
	h.svc.connectionFactory = func(ctx context.Context, c sqlc.SsoConnection) (Provider, error) {
		return newCustomProviderWithClient(ctx, h.idp.issuer(), c.ClientID, "test", h.svc.ConnectionCallbackURL(), h.idp.server.Client())
	}
	binding := strings.Repeat("b", 32)
	login := func(claims map[string]any) error {
		authURL, err := h.svc.StartConnection(h.ctx, uuid.Nil, connection, uuid.Nil, false, false, binding)
		if err != nil {
			t.Fatal(err)
		}
		u, _ := url.Parse(authURL)
		claims["nonce"] = u.Query().Get("nonce")
		h.idp.mint(h.idp.key, claims)
		_, err = h.svc.CompleteConnection(h.ctx, "code", u.Query().Get("state"), binding, uuid.Nil)
		return err
	}
	email := uuid.NewString() + "@example.com"
	if err := login(map[string]any{"sub": "subject-1", "email": email, "email_verified": false}); !ssoUX1Refused(err, 403, "idp_email_unverified") {
		t.Fatalf("unverified email: want 403 idp_email_unverified, got %v", err)
	}
	// Nothing was created for the unverified address.
	if _, err := h.q.GetUserByEmail(h.ctx, email); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("an account exists for an unverified email: %v", err)
	}
	// A token that cannot be verified at all keeps its own code.
	if err := login(map[string]any{"email": email, "email_verified": true}); !ssoUX1Refused(err, 401, "sso_verification_failed") {
		t.Fatalf("no subject: want 401 sso_verification_failed, got %v", err)
	}
}

// D11: Google or Microsoft not answering discovery is "the identity provider could not be reached", at
// the start and at the callback, as it already is for a connection. The provider's refusals written as
// typed errors (a Microsoft configuration without its tenant) keep their own code.
func TestSSOUX1DiscoveryFailureHasItsOwnCode(t *testing.T) {
	h := newFlowHarness(t)
	working := h.svc.factory
	binding := strings.Repeat("b", 32)

	h.svc.factory = func(context.Context, Config, string) (Provider, error) {
		return nil, errors.New(`oidc discovery for google: Get "https://accounts.google.com/.well-known/openid-configuration": dial tcp: i/o timeout`)
	}
	_, err := h.svc.StartLogin(h.ctx, h.org, "google", "", binding)
	if !ssoUX1Refused(err, 400, "sso_discovery_failed") {
		t.Fatalf("start: want 400 sso_discovery_failed, got %v", err)
	}
	if strings.Contains(err.Error(), "accounts.google.com") || strings.Contains(err.Error(), "dial tcp") {
		t.Fatalf("the transport error reached the answer: %v", err)
	}

	// The flow starts while the provider answers and the provider stops answering before the callback.
	h.svc.factory = working
	authURL, err := h.svc.StartLogin(h.ctx, h.org, "google", "/devices", binding)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(authURL)
	h.svc.factory = func(context.Context, Config, string) (Provider, error) {
		return nil, errors.New("oidc discovery for google: 503 Service Unavailable")
	}
	out, err := h.svc.HandleCallback(h.ctx, "google", "code", u.Query().Get("state"), binding, uuid.Nil)
	if !ssoUX1Refused(err, 400, "sso_discovery_failed") {
		t.Fatalf("callback: want 400 sso_discovery_failed, got %v", err)
	}
	if out.Next != "/devices" || out.UserID != uuid.Nil {
		t.Fatalf("the refusal must carry the return and no account: %+v", out)
	}

	// A typed refusal from the factory is not rewritten.
	h.svc.factory = func(context.Context, Config, string) (Provider, error) {
		return nil, apierr.BadRequest("sso_tenant_required", "Microsoft SSO requires your organization's Entra tenant ID")
	}
	if _, err = h.svc.StartLogin(h.ctx, h.org, "google", "", binding); !ssoUX1Refused(err, 400, "sso_tenant_required") {
		t.Fatalf("a typed refusal was rewritten: %v", err)
	}
}

// Review fix: the audit row of a save says which tenant was saved and whether the secret was replaced.
// With the secret optional, a tenant change that keeps the secret would otherwise read as a save that
// changed nothing.
func TestSSOUX1ConfigAuditCarriesTenantAndSecretReplaced(t *testing.T) {
	h := newSSOUX1ConfigHarness(t)
	const secret = "the-secret-value"
	if err := h.configs.Set(h.ctx, h.actor, h.org, "microsoft", "client-1", secret, " tenant-a ", true, nil); err != nil {
		t.Fatal(err)
	}
	if err := h.configs.Set(h.ctx, h.actor, h.org, "microsoft", "client-1", "", "tenant-b", true, nil); err != nil {
		t.Fatal(err)
	}
	if err := h.configs.Set(h.ctx, h.actor, h.org, "google", "client-g", secret, "", true, nil); err != nil {
		t.Fatal(err)
	}
	rows, err := h.tx.Query(h.ctx, "SELECT metadata FROM audit_logs WHERE org_id=$1 AND action='sso.config_updated'", h.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	type saved struct {
		Provider       string `json:"provider"`
		TenantID       string `json:"tenant_id"`
		SecretReplaced *bool  `json:"secret_replaced"`
		Fingerprint    string `json:"secret_fingerprint"`
	}
	byTenant := map[string]saved{}
	for rows.Next() {
		var raw []byte
		if err = rows.Scan(&raw); err != nil {
			t.Fatal(err)
		}
		if contains(raw, secret) {
			t.Fatal("the secret is in the audit row")
		}
		var fields map[string]json.RawMessage
		if err = json.Unmarshal(raw, &fields); err != nil {
			t.Fatal(err)
		}
		if _, ok := fields["tenant_id"]; !ok {
			t.Fatalf("no tenant_id in %s", raw)
		}
		var row saved
		if err = json.Unmarshal(raw, &row); err != nil {
			t.Fatal(err)
		}
		if row.SecretReplaced == nil || row.Fingerprint == "" {
			t.Fatalf("secret_replaced or the fingerprint is missing in %s", raw)
		}
		byTenant[row.Provider+"/"+row.TenantID] = row
	}
	if len(byTenant) != 3 {
		t.Fatalf("audit rows %+v", byTenant)
	}
	if first := byTenant["microsoft/tenant-a"]; !*first.SecretReplaced {
		t.Fatalf("the first save set the secret: %+v", first)
	}
	if kept := byTenant["microsoft/tenant-b"]; *kept.SecretReplaced || kept.Fingerprint != byTenant["microsoft/tenant-a"].Fingerprint {
		t.Fatalf("the tenant change kept the secret: %+v", kept)
	}
	// Google has no tenant: the field is present and empty.
	if google := byTenant["google/"]; !*google.SecretReplaced {
		t.Fatalf("google save: %+v", google)
	}
}
