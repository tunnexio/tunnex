package http

import (
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/tunnexio/tunnex/apps/api/internal/api"
	"github.com/tunnexio/tunnex/apps/api/internal/licence"
)

// SSO-UX-1 D21: with a lapsed or absent licence an administrator can still see, disable and remove
// company sign-in. A licence may stop granting; it must never stop reducing who can sign in. Everything
// that adds stays refused with edition_required.
//
// These run the real handlers and the real service against the database, on the one binary, with the
// licence taken away after the deployment was configured.

// ssoUX1Unlicensed are two deployments whose entitlement does not include SSO.
//
// ⚠ LIC-UX-1 PUT SSO IN EVERY TIER, Community included, so no real licence state lacks it any more. The D21
// seam is kept (moving SSO back must stay one line), so it is proven with the feature WITHHELD: once with
// no key, once with a long-lapsed one.
func ssoUX1Unlicensed(t *testing.T) map[string]*licence.Manager {
	t.Helper()
	states := map[string]*licence.Manager{
		"no licence":     licence.NewTestManagerWithout("", time.Now().Add(time.Hour), licence.FeatSSO),
		"lapsed licence": licence.NewTestManagerWithout("starter", time.Now().Add(-400*24*time.Hour), licence.FeatSSO),
	}
	for name, m := range states {
		if (apiServer{licence: m}).requireSSOAdmin() == nil {
			t.Fatalf("%s still grants SSO administration; this test would prove nothing", name)
		}
	}
	return states
}

type ssoUX1StoredConfig struct {
	clientID, fingerprint string
	sealed                string
	tenant                *string
	enabled               bool
	domains               []string
}

func ssoUX1ReadConfig(t *testing.T, f *ssoSEC1Fixture, provider string) (c ssoUX1StoredConfig, found bool) {
	t.Helper()
	var sealed []byte
	err := f.pool.QueryRow(f.ctx, `SELECT client_id, secret_fingerprint, client_secret_sealed, tenant_id, enabled, allowed_domains FROM sso_configs WHERE org_id=$1 AND provider=$2`, f.orgA, provider).
		Scan(&c.clientID, &c.fingerprint, &sealed, &c.tenant, &c.enabled, &c.domains)
	if err != nil {
		return c, false
	}
	c.sealed = string(sealed)
	return c, true
}

func ssoUX1SameConfig(a, b ssoUX1StoredConfig) bool {
	if a.clientID != b.clientID || a.fingerprint != b.fingerprint || a.sealed != b.sealed || a.enabled != b.enabled || len(a.domains) != len(b.domains) {
		return false
	}
	if (a.tenant == nil) != (b.tenant == nil) || (a.tenant != nil && *a.tenant != *b.tenant) {
		return false
	}
	for i := range a.domains {
		if a.domains[i] != b.domains[i] {
			return false
		}
	}
	return true
}

func TestSSOUX1D21GoogleAndMicrosoftWithoutALicence(t *testing.T) {
	for state, unlicensed := range ssoUX1Unlicensed(t) {
		t.Run(state, func(t *testing.T) {
			f := newSSOSEC1Fixture(t)
			admin := f.as(t, f.adminA)
			listed := []string{"example.com"}
			f.configure(t, "google", &listed)
			f.configure(t, "microsoft", nil)
			licensed := f.server.licence
			f.server.licence = unlicensed
			put := func(provider string, body api.SsoConfigRequest) error {
				_, err := f.server.SetSsoConfig(admin, api.SetSsoConfigRequestObject{OrgId: f.orgA, Provider: provider, Body: &body})
				return err
			}
			tenant, secret, empty := "tenant-a", "a-new-secret", ""
			stored, _ := ssoUX1ReadConfig(t, f, "google")

			// Seeing what exists.
			view, err := f.server.GetSsoConfig(admin, api.GetSsoConfigRequestObject{OrgId: f.orgA, Provider: "google"})
			if err != nil {
				t.Fatalf("reading the configuration: %v", err)
			}
			if body := view.(api.GetSsoConfig200JSONResponse).Body; body.ClientId != "test-client" || !body.Enabled {
				t.Fatalf("configuration read: %+v", body)
			}

			// Everything that adds or changes is still refused, and changes nothing.
			for name, body := range map[string]api.SsoConfigRequest{
				"saving it enabled":                     {ClientId: "test-client", Enabled: true, AllowedDomains: &listed},
				"disable with another client ID":        {ClientId: "another-client", Enabled: false, AllowedDomains: &listed},
				"disable with a new secret":             {ClientId: "test-client", ClientSecret: &secret, Enabled: false, AllowedDomains: &listed},
				"disable with another domain list":      {ClientId: "test-client", Enabled: false, AllowedDomains: &[]string{"example.com", "elsewhere.test"}},
				"disable with the domain list left out": {ClientId: "test-client", Enabled: false},
				"disable with a tenant":                 {ClientId: "test-client", Enabled: false, AllowedDomains: &listed, TenantId: &tenant},
			} {
				if err = put("google", body); !hasCode(err, 403, "edition_required") {
					t.Errorf("%s: want 403 edition_required, got %v", name, err)
				}
				if now, _ := ssoUX1ReadConfig(t, f, "google"); !ssoUX1SameConfig(now, stored) {
					t.Fatalf("%s: a refused save changed the configuration: %+v", name, now)
				}
			}
			if err = put("microsoft", api.SsoConfigRequest{ClientId: "test-client", Enabled: false, TenantId: &secret}); !hasCode(err, 403, "edition_required") {
				t.Errorf("disable with another tenant: want 403 edition_required, got %v", err)
			}
			if _, err = f.server.TestSsoProvider(f.withBinding(admin, ""), api.TestSsoProviderRequestObject{OrgId: f.orgA, Provider: "google"}); !hasCode(err, 403, "edition_required") {
				t.Errorf("test sign-in: want 403 edition_required, got %v", err)
			}
			// Removing is still "disable first".
			if _, err = f.server.RemoveSsoConfig(admin, api.RemoveSsoConfigRequestObject{OrgId: f.orgA, Provider: "google"}); !hasCode(err, 409, "sso_enabled") {
				t.Errorf("removing an enabled configuration: want 409 sso_enabled, got %v", err)
			}

			// Disabling: the save the console sends, with what is stored and the switch off. An empty
			// secret is "no secret".
			if err = put("google", api.SsoConfigRequest{ClientId: " test-client ", ClientSecret: &empty, Enabled: false, AllowedDomains: &[]string{"Example.com"}}); err != nil {
				t.Fatalf("disabling Google: %v", err)
			}
			now, _ := ssoUX1ReadConfig(t, f, "google")
			want := stored
			want.enabled = false
			if !ssoUX1SameConfig(now, want) {
				t.Fatalf("a disable wrote more than the switch:\n got %+v\nwant %+v", now, want)
			}
			if err = put("microsoft", api.SsoConfigRequest{ClientId: "test-client", Enabled: false, TenantId: &tenant}); err != nil {
				t.Fatalf("disabling Microsoft: %v", err)
			}
			// Disabling what is already disabled is the same request and is not an error.
			if err = put("google", api.SsoConfigRequest{ClientId: "test-client", Enabled: false, AllowedDomains: &listed}); err != nil {
				t.Fatalf("disabling again: %v", err)
			}
			// It cannot be turned back on without a licence.
			if err = put("google", api.SsoConfigRequest{ClientId: "test-client", Enabled: true, AllowedDomains: &listed}); !hasCode(err, 403, "edition_required") {
				t.Errorf("enabling again: want 403 edition_required, got %v", err)
			}
			// The disable is audited as a save that replaced no secret.
			var disables int
			if err = f.pool.QueryRow(f.ctx, `SELECT count(*) FROM audit_logs WHERE org_id=$1 AND action='sso.config_updated' AND actor_user_id=$2
				AND metadata->>'provider'='google' AND metadata->>'enabled'='false' AND metadata->>'secret_replaced'='false' AND metadata->>'client_id'='test-client'`, f.orgA, f.adminA.ID).Scan(&disables); err != nil || disables != 2 {
				t.Fatalf("%d audit rows for the two disables (%v)", disables, err)
			}

			// Removing.
			if _, err = f.server.RemoveSsoConfig(admin, api.RemoveSsoConfigRequestObject{OrgId: f.orgA, Provider: "google"}); err != nil {
				t.Fatalf("removing Google: %v", err)
			}
			if _, found := ssoUX1ReadConfig(t, f, "google"); found {
				t.Fatal("the configuration is still there")
			}
			if _, err = f.server.GetSsoConfig(admin, api.GetSsoConfigRequestObject{OrgId: f.orgA, Provider: "google"}); !hasCode(err, 404, "sso_not_configured") {
				t.Errorf("reading a removed configuration: %v", err)
			}
			if _, err = f.server.RemoveSsoConfig(admin, api.RemoveSsoConfigRequestObject{OrgId: f.orgA, Provider: "google"}); !hasCode(err, 404, "sso_not_configured") {
				t.Errorf("removing twice: %v", err)
			}
			// With nothing stored, a "disable" is a first save, and a first save is additive.
			if err = put("google", api.SsoConfigRequest{ClientId: "test-client", Enabled: false}); !hasCode(err, 403, "edition_required") {
				t.Errorf("a disable of nothing: want 403 edition_required, got %v", err)
			}
			if _, found := ssoUX1ReadConfig(t, f, "google"); found {
				t.Fatal("a refused first save created a configuration")
			}

			// The permission is unchanged: a member reads nothing more and changes nothing.
			member := f.as(t, f.memberA)
			if err = func() error {
				_, e := f.server.SetSsoConfig(member, api.SetSsoConfigRequestObject{OrgId: f.orgA, Provider: "microsoft", Body: &api.SsoConfigRequest{ClientId: "test-client", Enabled: false, TenantId: &tenant}})
				return e
			}(); !hasCode(err, 403, "forbidden") {
				t.Errorf("a member disabling: %v", err)
			}
			if _, err = f.server.RemoveSsoConfig(member, api.RemoveSsoConfigRequestObject{OrgId: f.orgA, Provider: "microsoft"}); !hasCode(err, 403, "forbidden") {
				t.Errorf("a member removing: %v", err)
			}
			if _, err = f.server.RemoveSsoConfig(f.as(t, f.outsider), api.RemoveSsoConfigRequestObject{OrgId: f.orgA, Provider: "microsoft"}); err == nil {
				t.Error("another organization's member removed a configuration")
			}
			// A deployment without the capability answers edition_required to all of it.
			bare := f.server
			bare.sso = nil
			if _, err = bare.GetSsoConfig(admin, api.GetSsoConfigRequestObject{OrgId: f.orgA, Provider: "microsoft"}); !hasCode(err, 403, "edition_required") {
				t.Errorf("no capability, read: %v", err)
			}
			if _, err = bare.RemoveSsoConfig(admin, api.RemoveSsoConfigRequestObject{OrgId: f.orgA, Provider: "microsoft"}); !hasCode(err, 403, "edition_required") {
				t.Errorf("no capability, remove: %v", err)
			}
			if _, err = bare.SetSsoConfig(admin, api.SetSsoConfigRequestObject{OrgId: f.orgA, Provider: "microsoft", Body: &api.SsoConfigRequest{ClientId: "test-client", Enabled: false, TenantId: &tenant}}); !hasCode(err, 403, "edition_required") {
				t.Errorf("no capability, disable: %v", err)
			}

			// With the licence back, saving works as it always did.
			f.server.licence = licensed
			if err = put("google", api.SsoConfigRequest{ClientId: "test-client", ClientSecret: &secret, Enabled: true, AllowedDomains: &listed}); err != nil {
				t.Fatalf("saving with a licence: %v", err)
			}
		})
	}
}

func TestSSOUX1D21ConnectionsWithoutALicence(t *testing.T) {
	for state, unlicensed := range ssoUX1Unlicensed(t) {
		t.Run(state, func(t *testing.T) {
			f := newSSOSEC1Fixture(t)
			admin := f.as(t, f.adminA)
			connection, tested := uuid.New(), uuid.New()
			for _, id := range []uuid.UUID{connection, tested} {
				if _, err := f.pool.Exec(f.ctx, `INSERT INTO sso_connections(id,org_id,name,provider,issuer_url,client_id,client_secret_sealed,enabled,revision,tested_revision) VALUES($1,$2,$3,'oidc','https://identity.example.com','client','sealed',true,1,1)`, id, f.orgA, "Company "+id.String()[:8]); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := f.pool.Exec(f.ctx, `INSERT INTO sso_connection_identities(connection_id,issuer_url,subject,user_id) VALUES($1,'https://identity.example.com','subject-1',$2)`, connection, f.memberA.ID); err != nil {
				t.Fatal(err)
			}
			f.server.licence = unlicensed
			enabled := func(id uuid.UUID) (on, found bool) {
				found = f.pool.QueryRow(f.ctx, `SELECT enabled FROM sso_connections WHERE id=$1`, id).Scan(&on) == nil
				return on, found
			}

			// Seeing what exists, and who signs in through it.
			list, err := f.server.ListSsoConnections(admin, api.ListSsoConnectionsRequestObject{OrgId: f.orgA})
			if err != nil {
				t.Fatalf("listing connections: %v", err)
			}
			if items := list.(api.ListSsoConnections200JSONResponse).Items; len(items) != 2 {
				t.Fatalf("%d connections listed, want 2", len(items))
			}
			usage, err := f.server.GetSsoConnectionUsage(admin, api.GetSsoConnectionUsageRequestObject{OrgId: f.orgA, ConnectionId: connection})
			if err != nil || usage.(api.GetSsoConnectionUsage200JSONResponse).LinkedPeople != 1 {
				t.Fatalf("usage: %+v %v", usage, err)
			}

			// Everything that adds is still refused.
			secret := "a-secret"
			if _, err = f.server.SaveSsoConnection(admin, api.SaveSsoConnectionRequestObject{OrgId: f.orgA, ConnectionId: connection, Body: &api.SaveSsoConnectionJSONRequestBody{Name: "Renamed", Provider: "oidc", IssuerUrl: "https://identity.example.com", ClientId: "client"}}); !hasCode(err, 403, "edition_required") {
				t.Errorf("saving a connection: want 403 edition_required, got %v", err)
			}
			if _, err = f.server.SaveSsoConnection(admin, api.SaveSsoConnectionRequestObject{OrgId: f.orgA, ConnectionId: uuid.New(), Body: &api.SaveSsoConnectionJSONRequestBody{Name: "New", Provider: "oidc", IssuerUrl: "https://new.example.com", ClientId: "client", ClientSecret: &secret}}); !hasCode(err, 403, "edition_required") {
				t.Errorf("adding a connection: want 403 edition_required, got %v", err)
			}
			if _, err = f.server.TestSsoConnection(f.withBinding(admin, ""), api.TestSsoConnectionRequestObject{OrgId: f.orgA, ConnectionId: connection, Body: &api.TestSsoConnectionJSONRequestBody{}}); !hasCode(err, 403, "edition_required") {
				t.Errorf("testing a connection: want 403 edition_required, got %v", err)
			}
			// Removing is still "disable first".
			if _, err = f.server.RemoveSsoConnection(admin, api.RemoveSsoConnectionRequestObject{OrgId: f.orgA, ConnectionId: connection}); !hasCode(err, 409, "connection_enabled") {
				t.Errorf("removing an enabled connection: want 409 connection_enabled, got %v", err)
			}

			// Disabling: the activation call carries only the switch.
			if _, err = f.server.ActivateSsoConnection(admin, api.ActivateSsoConnectionRequestObject{OrgId: f.orgA, ConnectionId: connection, Body: &api.ActivateSsoConnectionJSONRequestBody{Revision: 1, Enabled: false}}); err != nil {
				t.Fatalf("disabling a connection: %v", err)
			}
			if on, _ := enabled(connection); on {
				t.Fatal("the connection is still enabled")
			}
			var name, issuer, client string
			var revision int64
			if err = f.pool.QueryRow(f.ctx, `SELECT name, issuer_url, client_id, revision FROM sso_connections WHERE id=$1`, connection).Scan(&name, &issuer, &client, &revision); err != nil || issuer != "https://identity.example.com" || client != "client" || revision != 1 || name != "Company "+connection.String()[:8] {
				t.Fatalf("a disable changed the connection: %s %s %s %d (%v)", name, issuer, client, revision, err)
			}
			// It cannot be turned back on without a licence, though it is tested.
			if _, err = f.server.ActivateSsoConnection(admin, api.ActivateSsoConnectionRequestObject{OrgId: f.orgA, ConnectionId: connection, Body: &api.ActivateSsoConnectionJSONRequestBody{Revision: 1, Enabled: true}}); !hasCode(err, 403, "edition_required") {
				t.Errorf("enabling a connection: want 403 edition_required, got %v", err)
			}
			if on, _ := enabled(connection); on {
				t.Fatal("a refused enable turned the connection on")
			}

			// Removing.
			if _, err = f.server.RemoveSsoConnection(admin, api.RemoveSsoConnectionRequestObject{OrgId: f.orgA, ConnectionId: connection}); err != nil {
				t.Fatalf("removing a connection: %v", err)
			}
			if _, found := enabled(connection); found {
				t.Fatal("the connection is still there")
			}
			if on, found := enabled(tested); !found || !on {
				t.Fatal("the other connection was touched")
			}

			// The permission is unchanged.
			member := f.as(t, f.memberA)
			if _, err = f.server.ActivateSsoConnection(member, api.ActivateSsoConnectionRequestObject{OrgId: f.orgA, ConnectionId: tested, Body: &api.ActivateSsoConnectionJSONRequestBody{Revision: 1, Enabled: false}}); !hasCode(err, 403, "forbidden") {
				t.Errorf("a member disabling a connection: %v", err)
			}
			if _, err = f.server.RemoveSsoConnection(member, api.RemoveSsoConnectionRequestObject{OrgId: f.orgA, ConnectionId: tested}); !hasCode(err, 403, "forbidden") {
				t.Errorf("a member removing a connection: %v", err)
			}
			if _, err = f.server.GetSsoConnectionUsage(member, api.GetSsoConnectionUsageRequestObject{OrgId: f.orgA, ConnectionId: tested}); !hasCode(err, 403, "forbidden") {
				t.Errorf("a member reading usage: %v", err)
			}
			// A deployment without the capability answers edition_required to all of it.
			bare := f.server
			bare.sso = nil
			if _, err = bare.ListSsoConnections(admin, api.ListSsoConnectionsRequestObject{OrgId: f.orgA}); !hasCode(err, 403, "edition_required") {
				t.Errorf("no capability, list: %v", err)
			}
			if _, err = bare.RemoveSsoConnection(admin, api.RemoveSsoConnectionRequestObject{OrgId: f.orgA, ConnectionId: tested}); !hasCode(err, 403, "edition_required") {
				t.Errorf("no capability, remove: %v", err)
			}
			if _, err = bare.ActivateSsoConnection(admin, api.ActivateSsoConnectionRequestObject{OrgId: f.orgA, ConnectionId: tested, Body: &api.ActivateSsoConnectionJSONRequestBody{Revision: 1, Enabled: false}}); !hasCode(err, 403, "edition_required") {
				t.Errorf("no capability, disable: %v", err)
			}
		})
	}
}
