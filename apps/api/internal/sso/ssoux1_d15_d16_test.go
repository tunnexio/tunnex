package sso

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/tunnexio/tunnex/apps/api/db/sqlc"
)

// SSO-UX-1 D15 (test sign-in for Google and Microsoft) and D16 (removal) in the service.

// ssoUX1Admin makes the harness actor a verified owner of the organization.
func ssoUX1Admin(t *testing.T, h *flowHarness) {
	t.Helper()
	if _, err := h.tx.Exec(h.ctx, "UPDATE users SET email_verified_at=now() WHERE id=$1", h.actor); err != nil {
		t.Fatal(err)
	}
	if _, err := h.tx.Exec(h.ctx, "INSERT INTO memberships (org_id,user_id,role) VALUES ($1,$2,'owner')", h.org, h.actor); err != nil {
		t.Fatal(err)
	}
}

type ssoUX1Counts struct{ users, memberships, identities, connectionIdentities, memberAudit int }

func ssoUX1Count(t *testing.T, h *flowHarness) ssoUX1Counts {
	t.Helper()
	var c ssoUX1Counts
	for query, into := range map[string]*int{
		"SELECT count(*) FROM users":                                                                  &c.users,
		"SELECT count(*) FROM memberships":                                                            &c.memberships,
		"SELECT count(*) FROM sso_provider_identities":                                                &c.identities,
		"SELECT count(*) FROM sso_connection_identities":                                              &c.connectionIdentities,
		"SELECT count(*) FROM audit_logs WHERE action LIKE 'member.%' OR action LIKE 'sso.identity%'": &c.memberAudit,
	} {
		if err := h.tx.QueryRow(h.ctx, query).Scan(into); err != nil {
			t.Fatalf("%s: %v", query, err)
		}
	}
	return c
}

// testedOutcomes returns the outcome of every sso.config_tested row of the organization.
func ssoUX1TestedOutcomes(t *testing.T, h *flowHarness) []string {
	t.Helper()
	rows, err := h.tx.Query(h.ctx, "SELECT metadata, actor_user_id FROM audit_logs WHERE org_id=$1 AND action='sso.config_tested' ORDER BY id", h.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var raw []byte
		var actor uuid.UUID
		if err = rows.Scan(&raw, &actor); err != nil {
			t.Fatal(err)
		}
		if actor != h.actor {
			t.Fatalf("the test is audited to %s, want the administrator who ran it", actor)
		}
		var fields map[string]any
		if err = json.Unmarshal(raw, &fields); err != nil {
			t.Fatal(err)
		}
		// Provider and outcome, and nothing about the person who signed in at the provider.
		if len(fields) != 2 || fields["provider"] != "google" {
			t.Fatalf("audit metadata %s", raw)
		}
		if strings.Contains(string(raw), "@") || strings.Contains(string(raw), "subject") {
			t.Fatalf("the audit row names the identity: %s", raw)
		}
		out = append(out, fields["outcome"].(string))
	}
	return out
}

func (h *flowHarness) startTest(t *testing.T, binding string) (state, nonce string) {
	t.Helper()
	authURL, err := h.svc.StartTest(h.ctx, h.org, "google", h.actor, binding)
	if err != nil {
		t.Fatalf("StartTest: %v", err)
	}
	u, _ := url.Parse(authURL)
	return u.Query().Get("state"), u.Query().Get("nonce")
}

// D15: a saved configuration can be tested while it is disabled, the answer is verified as a sign-in's
// is, and nothing is created, linked or signed in.
func TestSSOUX1TestSignInVerifiesAndCreatesNothing(t *testing.T) {
	h := newFlowHarness(t)
	ssoUX1Admin(t, h)
	// Saved and disabled. Sign-in is refused; the test is not.
	if err := h.svc.configs.Set(h.ctx, h.actor, h.org, "google", "test-client", "", "", false, []string{"example.com"}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.svc.StartLogin(h.ctx, h.org, "google", "", harnessBinding); code(err) != "sso_not_configured" {
		t.Fatalf("sign-in through a disabled configuration: %v", err)
	}
	if _, err := h.svc.StartLink(h.ctx, h.org, "google", h.actor, harnessBinding); code(err) != "sso_not_configured" {
		t.Fatalf("link through a disabled configuration: %v", err)
	}
	before := ssoUX1Count(t, h)

	state, nonce := h.startTest(t, harnessBinding)
	h.idp.mint(h.idp.key, map[string]any{"sub": "google-new-person", "email": "newcomer@example.com", "email_verified": true, "name": "New", "nonce": nonce})
	out, err := h.svc.HandleCallback(h.ctx, "google", "code", state, harnessBinding, h.actor)
	if err != nil {
		t.Fatalf("test callback: %v", err)
	}
	if !out.Test || out.Link || out.UserID != uuid.Nil || out.AppAuthEpoch != 0 || out.OrgID != h.org || out.Provider != "google" {
		t.Fatalf("a test must carry no account and no session authority: %+v", out)
	}
	if after := ssoUX1Count(t, h); after != before {
		t.Fatalf("a test changed rows: before %+v after %+v", before, after)
	}
	if got := ssoUX1TestedOutcomes(t, h); len(got) != 1 || got[0] != "verified" {
		t.Fatalf("audit outcomes %v", got)
	}
	// The configuration is as it was: still disabled.
	if cfg, e := h.svc.configs.Get(h.ctx, h.org, "google"); e != nil || cfg.Enabled {
		t.Fatalf("the test changed the configuration: %+v %v", cfg, e)
	}
	// The state is used up.
	if _, err = h.svc.HandleCallback(h.ctx, "google", "code", state, harnessBinding, h.actor); code(err) != "invalid_state" {
		t.Fatalf("replay: %v", err)
	}
	// An enabled configuration is tested the same way.
	if err = h.svc.configs.Set(h.ctx, h.actor, h.org, "google", "test-client", "", "", true, []string{"example.com"}); err != nil {
		t.Fatal(err)
	}
	state, nonce = h.startTest(t, harnessBinding)
	h.idp.mint(h.idp.key, map[string]any{"sub": "google-new-person", "email": "newcomer@example.com", "email_verified": true, "nonce": nonce})
	if out, err = h.svc.HandleCallback(h.ctx, "google", "code", state, harnessBinding, h.actor); err != nil || !out.Test || out.UserID != uuid.Nil {
		t.Fatalf("test of an enabled configuration: %+v %v", out, err)
	}
	if after := ssoUX1Count(t, h); after != before {
		t.Fatalf("a test of an enabled configuration changed rows: %+v", after)
	}
}

// D15: only the browser and the session that started a test can complete it.
func TestSSOUX1TestSignInIsBoundToBrowserAndSession(t *testing.T) {
	h := newFlowHarness(t)
	ssoUX1Admin(t, h)
	state, nonce := h.startTest(t, harnessBinding)
	h.idp.mint(h.idp.key, map[string]any{"sub": "s", "email": "a@example.com", "email_verified": true, "nonce": nonce})

	// Another browser: refused, and the flow is left for the browser that owns it.
	out, err := h.svc.HandleCallback(h.ctx, "google", "code", state, strings.Repeat("x", 32), h.actor)
	if code(err) != "invalid_state" || out.Test {
		t.Fatalf("another browser: %+v %v", out, err)
	}
	// The right browser, signed in as somebody else or signed out: refused as stale, back to Settings.
	for name, actor := range map[string]uuid.UUID{"signed out": uuid.Nil, "another account": uuid.New()} {
		state, nonce = h.startTest(t, harnessBinding)
		h.idp.mint(h.idp.key, map[string]any{"sub": "s", "email": "a@example.com", "email_verified": true, "nonce": nonce})
		out, err = h.svc.HandleCallback(h.ctx, "google", "code", state, harnessBinding, actor)
		if code(err) != "sso_test_stale" || !out.Test {
			t.Fatalf("%s: %+v %v", name, out, err)
		}
	}
	// The administrator lost the permission while at the provider.
	state, nonce = h.startTest(t, harnessBinding)
	h.idp.mint(h.idp.key, map[string]any{"sub": "s", "email": "a@example.com", "email_verified": true, "nonce": nonce})
	if _, err = h.tx.Exec(h.ctx, "UPDATE memberships SET role='member' WHERE org_id=$1 AND user_id=$2", h.org, h.actor); err != nil {
		t.Fatal(err)
	}
	if out, err = h.svc.HandleCallback(h.ctx, "google", "code", state, harnessBinding, h.actor); code(err) != "forbidden" || !out.Test {
		t.Fatalf("demoted administrator: %+v %v", out, err)
	}
	// Nobody starts a test without a session, and there is nothing to test before a save.
	if _, err = h.svc.StartTest(h.ctx, h.org, "google", uuid.Nil, harnessBinding); err == nil {
		t.Fatal("a test started without an account")
	}
	if _, err = h.svc.StartTest(h.ctx, h.org, "microsoft", h.actor, harnessBinding); code(err) != "sso_not_configured" {
		t.Fatalf("test of a provider that is not saved: %v", err)
	}
	if _, err = h.svc.StartTest(h.ctx, uuid.New(), "google", h.actor, harnessBinding); code(err) != "sso_not_configured" {
		t.Fatalf("test in an organization without the provider: %v", err)
	}
}

// D15: what would refuse a sign-in before any account is looked at refuses the test, under its code.
func TestSSOUX1TestSignInReportsWhatFailed(t *testing.T) {
	h := newFlowHarness(t)
	ssoUX1Admin(t, h)
	before := ssoUX1Count(t, h)
	for name, tc := range map[string]struct {
		claims map[string]any
		code   string
		want   string
	}{
		"token for another nonce": {map[string]any{"sub": "s", "email": "a@example.com", "email_verified": true, "nonce": "not-this-flow"}, "code", "sso_verification_failed"},
		"unverified email":        {map[string]any{"sub": "s", "email": "a@example.com", "email_verified": false}, "code", "idp_email_unverified"},
		"domain not allowed":      {map[string]any{"sub": "s", "email": "a@elsewhere.test", "email_verified": true}, "code", "sso_domain_not_allowed"},
		"cancelled":               {map[string]any{"sub": "s", "email": "a@example.com", "email_verified": true}, "", "sso_consent_denied"},
	} {
		state, nonce := h.startTest(t, harnessBinding)
		if _, fixed := tc.claims["nonce"]; !fixed {
			tc.claims["nonce"] = nonce
		}
		h.idp.mint(h.idp.key, tc.claims)
		out, err := h.svc.HandleCallback(h.ctx, "google", tc.code, state, harnessBinding, h.actor)
		if code(err) != tc.want || !out.Test || out.UserID != uuid.Nil {
			t.Fatalf("%s: want %s, got %+v %v", name, tc.want, out, err)
		}
	}
	if after := ssoUX1Count(t, h); after != before {
		t.Fatalf("failed tests changed rows: %+v", after)
	}
	// Each attempt that reached the provider's answer is audited with its outcome.
	got := map[string]int{}
	for _, outcome := range ssoUX1TestedOutcomes(t, h) {
		got[outcome]++
	}
	for _, want := range []string{"sso_verification_failed", "idp_email_unverified", "sso_domain_not_allowed", "sso_consent_denied"} {
		if got[want] != 1 {
			t.Fatalf("audit outcomes %v, want one %s", got, want)
		}
	}
}

// D16: a disabled Google or Microsoft configuration is removed with its secret; the links between people
// and their provider accounts stay; the next save is a first save again.
func TestSSOUX1RemoveConfigKeepsIdentities(t *testing.T) {
	h := newFlowHarness(t)
	ssoUX1Admin(t, h)
	if err := h.q.InsertSSOProviderIdentity(h.ctx, sqlc.InsertSSOProviderIdentityParams{OrgID: h.org, Provider: "google", Issuer: h.idp.issuer(), Subject: "google-123", UserID: h.actor}); err != nil {
		t.Fatal(err)
	}
	// Enabled: refused, nothing removed.
	if err := h.svc.configs.Remove(h.ctx, h.actor, h.org, "google"); !ssoUX1Refused(err, 409, "sso_enabled") {
		t.Fatalf("removing an enabled configuration: %v", err)
	}
	if _, err := h.svc.configs.Get(h.ctx, h.org, "google"); err != nil {
		t.Fatalf("a refused removal deleted the configuration: %v", err)
	}
	if err := h.svc.configs.Remove(h.ctx, h.actor, h.org, "microsoft"); !ssoUX1Refused(err, 404, "sso_not_configured") {
		t.Fatalf("removing what is not configured: %v", err)
	}
	if err := h.svc.configs.Set(h.ctx, h.actor, h.org, "google", "test-client", "", "", false, nil); err != nil {
		t.Fatal(err)
	}
	// Another organization's configuration of the same provider is not this one's to remove.
	other := uuid.New()
	if _, err := h.tx.Exec(h.ctx, "INSERT INTO organizations (id,name,slug) VALUES ($1,'P',$2)", other, "ux1-"+other.String()); err != nil {
		t.Fatal(err)
	}
	if err := h.svc.configs.Set(h.ctx, h.actor, other, "google", "their-client", "their-secret", "", false, nil); err != nil {
		t.Fatal(err)
	}

	if err := h.svc.configs.Remove(h.ctx, h.actor, h.org, "google"); err != nil {
		t.Fatalf("remove: %v", err)
	}
	var rows int
	if err := h.tx.QueryRow(h.ctx, "SELECT count(*) FROM sso_configs WHERE org_id=$1", h.org).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("the configuration row is still there (%d, %v)", rows, err)
	}
	if _, err := h.svc.configs.Get(h.ctx, other, "google"); err != nil {
		t.Fatalf("another organization's configuration was removed: %v", err)
	}
	if bound, err := h.q.GetSSOProviderIdentity(h.ctx, sqlc.GetSSOProviderIdentityParams{OrgID: h.org, Provider: "google", Issuer: h.idp.issuer(), Subject: "google-123"}); err != nil || bound != h.actor {
		t.Fatalf("the link between the person and the provider account was removed: %v", err)
	}
	var meta []byte
	if err := h.tx.QueryRow(h.ctx, "SELECT metadata FROM audit_logs WHERE org_id=$1 AND action='sso.config_removed' AND actor_user_id=$2", h.org, h.actor).Scan(&meta); err != nil {
		t.Fatalf("no audit row: %v", err)
	}
	var fields map[string]any
	_ = json.Unmarshal(meta, &fields)
	if len(fields) != 3 || fields["provider"] != "google" || fields["client_id"] != "test-client" || fields["tenant_id"] != "" {
		t.Fatalf("audit metadata %s", meta)
	}

	// Gone means gone: every start answers "not configured", and a save without a secret is a first save.
	if _, err := h.svc.StartLogin(h.ctx, h.org, "google", "", harnessBinding); code(err) != "sso_not_configured" {
		t.Fatalf("sign-in after removal: %v", err)
	}
	if _, err := h.svc.StartLink(h.ctx, h.org, "google", h.actor, harnessBinding); code(err) != "sso_not_configured" {
		t.Fatalf("link after removal: %v", err)
	}
	if _, err := h.svc.StartTest(h.ctx, h.org, "google", h.actor, harnessBinding); code(err) != "sso_not_configured" {
		t.Fatalf("test after removal: %v", err)
	}
	if err := h.svc.configs.Set(h.ctx, h.actor, h.org, "google", "test-client", "", "", false, nil); !ssoUX1Refused(err, 400, "sso_secret_required") {
		t.Fatalf("a save without a secret after removal: %v", err)
	}
	if err := h.svc.configs.Remove(h.ctx, h.actor, h.org, "google"); !ssoUX1Refused(err, 404, "sso_not_configured") {
		t.Fatalf("removing twice: %v", err)
	}
	// Configured again for the same issuer, the same person signs in as the same account.
	if err := h.svc.configs.Set(h.ctx, h.actor, h.org, "google", "test-client", "a-new-secret", "", true, []string{"example.com"}); err != nil {
		t.Fatal(err)
	}
	state, nonce := h.start(t)
	h.idp.mint(h.idp.key, map[string]any{"sub": "google-123", "email": "whatever@example.com", "email_verified": true, "nonce": nonce})
	if uid, err := h.callback("google", "code", state); err != nil || uid != h.actor {
		t.Fatalf("sign-in after configuring again: %s %v", uid, err)
	}
}

// D16: a flow that was at the provider when the configuration was removed ends as "not configured".
func TestSSOUX1PendingFlowAfterConfigRemoval(t *testing.T) {
	h := newFlowHarness(t)
	ssoUX1Admin(t, h)
	loginState, loginNonce := h.start(t)
	testState, _ := h.startTest(t, harnessBinding)
	if err := h.svc.configs.Set(h.ctx, h.actor, h.org, "google", "test-client", "", "", false, nil); err != nil {
		t.Fatal(err)
	}
	if err := h.svc.configs.Remove(h.ctx, h.actor, h.org, "google"); err != nil {
		t.Fatal(err)
	}
	h.idp.mint(h.idp.key, map[string]any{"sub": "s", "email": "a@example.com", "email_verified": true, "nonce": loginNonce})
	if _, err := h.callback("google", "code", loginState); code(err) != "sso_not_configured" {
		t.Fatalf("pending sign-in: %v", err)
	}
	if _, err := h.svc.HandleCallback(h.ctx, "google", "code", testState, harnessBinding, h.actor); code(err) != "sso_not_configured" {
		t.Fatalf("pending test: %v", err)
	}
}

func ssoUX1Connection(t *testing.T, h *flowHarness, org uuid.UUID, enabled bool) uuid.UUID {
	t.Helper()
	id := uuid.New()
	if _, err := h.tx.Exec(h.ctx, `INSERT INTO sso_connections(id,org_id,name,provider,issuer_url,client_id,client_secret_sealed,enabled,revision,tested_revision) VALUES($1,$2,'Company','okta','https://company.okta.com','client','sealed',$3,1,1)`, id, org, enabled); err != nil {
		t.Fatal(err)
	}
	return id
}

func ssoUX1Person(t *testing.T, h *flowHarness, connection uuid.UUID, withPassword, deleted bool) uuid.UUID {
	t.Helper()
	id := uuid.New()
	var hash *string
	if withPassword {
		v := "hash"
		hash = &v
	}
	if _, err := h.tx.Exec(h.ctx, "INSERT INTO users (id,email,name,password_hash) VALUES ($1,$2,'P',$3)", id, id.String()+"@example.com", hash); err != nil {
		t.Fatal(err)
	}
	if deleted {
		if _, err := h.tx.Exec(h.ctx, "UPDATE users SET deleted_at=now() WHERE id=$1", id); err != nil {
			t.Fatal(err)
		}
	}
	if err := h.q.LinkSSOConnectionIdentity(h.ctx, sqlc.LinkSSOConnectionIdentityParams{ConnectionID: connection, IssuerUrl: "https://company.okta.com", Subject: "sub-" + id.String(), UserID: id}); err != nil {
		t.Fatal(err)
	}
	return id
}

// D16: the confirmation of removing a connection says how many people sign in through it and how many
// of them have no password.
func TestSSOUX1ConnectionUsage(t *testing.T) {
	h := newFlowHarness(t)
	connection := ssoUX1Connection(t, h, h.org, true)
	usage, err := h.svc.ConnectionUsage(h.ctx, h.org, connection)
	if err != nil || usage.LinkedPeople != 0 || usage.WithoutPassword != 0 {
		t.Fatalf("empty connection: %+v %v", usage, err)
	}
	ssoUX1Person(t, h, connection, true, false)
	ssoUX1Person(t, h, connection, false, false)
	ssoUX1Person(t, h, connection, false, false)
	ssoUX1Person(t, h, connection, false, true) // a deleted account is nobody
	// Another connection of the organization, and another organization's connection, are not counted.
	ssoUX1Person(t, h, ssoUX1Connection(t, h, h.org, false), false, false)
	other := uuid.New()
	if _, err = h.tx.Exec(h.ctx, "INSERT INTO organizations (id,name,slug) VALUES ($1,'P',$2)", other, "ux1-"+other.String()); err != nil {
		t.Fatal(err)
	}
	theirs := ssoUX1Connection(t, h, other, false)
	ssoUX1Person(t, h, theirs, false, false)

	usage, err = h.svc.ConnectionUsage(h.ctx, h.org, connection)
	if err != nil || usage.LinkedPeople != 3 || usage.WithoutPassword != 2 {
		t.Fatalf("usage %+v %v, want 3 people of whom 2 without a password", usage, err)
	}
	// Another organization's connection is not found from here, and neither is an unknown one.
	if _, err = h.svc.ConnectionUsage(h.ctx, h.org, theirs); !ssoUX1Refused(err, 404, "sso_not_configured") {
		t.Fatalf("usage of another organization's connection: %v", err)
	}
	if _, err = h.svc.ConnectionUsage(h.ctx, h.org, uuid.New()); !ssoUX1Refused(err, 404, "sso_not_configured") {
		t.Fatalf("usage of an unknown connection: %v", err)
	}
}

// D16: a disabled connection that directory sync does not use is removed with its links, and only its
// links. The people stay.
func TestSSOUX1RemoveConnection(t *testing.T) {
	h := newFlowHarness(t)
	ssoUX1Admin(t, h)
	connection := ssoUX1Connection(t, h, h.org, true)
	kept := ssoUX1Connection(t, h, h.org, false)
	person := ssoUX1Person(t, h, connection, false, false)
	ssoUX1Person(t, h, connection, true, false)
	elsewhere := ssoUX1Person(t, h, kept, false, false)
	other := uuid.New()
	if _, err := h.tx.Exec(h.ctx, "INSERT INTO organizations (id,name,slug) VALUES ($1,'P',$2)", other, "ux1-"+other.String()); err != nil {
		t.Fatal(err)
	}
	theirs := ssoUX1Connection(t, h, other, false)
	ssoUX1Person(t, h, theirs, false, false)
	identities := func(id uuid.UUID) (n int) {
		if err := h.tx.QueryRow(h.ctx, "SELECT count(*) FROM sso_connection_identities WHERE connection_id=$1", id).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	// Enabled: refused.
	if err := h.svc.RemoveConnection(h.ctx, h.actor, h.org, connection); !ssoUX1Refused(err, 409, "connection_enabled") {
		t.Fatalf("removing an enabled connection: %v", err)
	}
	if _, err := h.tx.Exec(h.ctx, "UPDATE sso_connections SET enabled=false WHERE id=$1", connection); err != nil {
		t.Fatal(err)
	}
	// Directory sync is bound to it: refused, enabled or not.
	if _, err := h.tx.Exec(h.ctx, `INSERT INTO idp_sync_configs(org_id,provider,client_id,secret_sealed,enabled,okta_org_url,sso_connection_id) VALUES($1,'okta','directory','sealed',false,'https://company.okta.com',$2)`, h.org, connection); err != nil {
		t.Fatal(err)
	}
	if err := h.svc.RemoveConnection(h.ctx, h.actor, h.org, connection); !ssoUX1Refused(err, 409, "connection_in_use") {
		t.Fatalf("removing a connection directory sync uses: %v", err)
	}
	if identities(connection) != 2 {
		t.Fatal("a refused removal deleted links")
	}
	if _, err := h.tx.Exec(h.ctx, "DELETE FROM idp_sync_configs WHERE org_id=$1", h.org); err != nil {
		t.Fatal(err)
	}
	// Another organization's connection, and an unknown one, are not found.
	if err := h.svc.RemoveConnection(h.ctx, h.actor, h.org, theirs); !ssoUX1Refused(err, 404, "sso_not_configured") {
		t.Fatalf("removing another organization's connection: %v", err)
	}
	if err := h.svc.RemoveConnection(h.ctx, h.actor, h.org, uuid.New()); !ssoUX1Refused(err, 404, "sso_not_configured") {
		t.Fatalf("removing an unknown connection: %v", err)
	}

	// A sign-in that is at the provider when the connection is removed.
	if _, err := h.tx.Exec(h.ctx, "UPDATE sso_connections SET enabled=true WHERE id=$1", connection); err != nil {
		t.Fatal(err)
	}
	h.svc.connectionFactory = func(ctx context.Context, c sqlc.SsoConnection) (Provider, error) {
		return newCustomProviderWithClient(ctx, h.idp.issuer(), c.ClientID, "test", h.svc.ConnectionCallbackURL(), h.idp.server.Client())
	}
	binding := strings.Repeat("b", 32)
	authURL, err := h.svc.StartConnection(h.ctx, uuid.Nil, connection, uuid.Nil, false, false, binding)
	if err != nil {
		t.Fatal(err)
	}
	pending, _ := url.Parse(authURL)
	if _, err = h.tx.Exec(h.ctx, "UPDATE sso_connections SET enabled=false WHERE id=$1", connection); err != nil {
		t.Fatal(err)
	}

	if err = h.svc.RemoveConnection(h.ctx, h.actor, h.org, connection); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if identities(connection) != 0 || identities(kept) != 1 || identities(theirs) != 1 {
		t.Fatalf("links after removal: removed %d, sibling %d, other organization %d", identities(connection), identities(kept), identities(theirs))
	}
	connections, err := h.svc.ListConnections(h.ctx, h.org)
	if err != nil || len(connections) != 1 || connections[0].ID != kept {
		t.Fatalf("connections after removal: %v %v", connections, err)
	}
	// The people are still there, active, with whatever they had.
	for _, id := range []uuid.UUID{person, elsewhere} {
		if u, e := h.q.GetUserByID(h.ctx, id); e != nil || u.Status != "active" {
			t.Fatalf("a person was removed or deactivated: %v", e)
		}
	}
	var meta []byte
	if err = h.tx.QueryRow(h.ctx, "SELECT metadata FROM audit_logs WHERE org_id=$1 AND action='sso.connection_removed' AND actor_user_id=$2", h.org, h.actor).Scan(&meta); err != nil {
		t.Fatalf("no audit row: %v", err)
	}
	var fields map[string]any
	_ = json.Unmarshal(meta, &fields)
	if fields["connection_id"] != connection.String() || fields["name"] != "Company" || fields["provider"] != "okta" || fields["issuer_url"] != "https://company.okta.com" || fields["linked_people"] != float64(2) {
		t.Fatalf("audit metadata %s", meta)
	}
	// The pending sign-in finds no connection and ends without an account or a session.
	out, err := h.svc.CompleteConnection(h.ctx, "code", pending.Query().Get("state"), binding, uuid.Nil)
	if code(err) != "sso_test_stale" || out.UserID != uuid.Nil {
		t.Fatalf("pending sign-in after removal: %+v %v", out, err)
	}
	if _, err = h.svc.StartConnection(h.ctx, uuid.Nil, connection, uuid.Nil, false, false, binding); code(err) != "sso_not_configured" {
		t.Fatalf("starting a removed connection: %v", err)
	}
	if err = h.svc.RemoveConnection(h.ctx, h.actor, h.org, connection); !ssoUX1Refused(err, 404, "sso_not_configured") {
		t.Fatalf("removing twice: %v", err)
	}
}

// D15 follow-up: when the provider itself refused (an `error` other than access_denied), the audit row
// of a test says so, with the code the browser is sent. The provider's word is believed only after the
// state and the browser binding are verified: for another browser it changes nothing.
func TestSSOUX1TestAuditNamesTheProviderRefusal(t *testing.T) {
	h := newFlowHarness(t)
	ssoUX1Admin(t, h)
	for providerError, want := range map[string]string{
		"interaction_required": "sso_provider_refused",
		"server_error":         "sso_provider_refused",
		"access_denied":        "sso_consent_denied",
		"":                     "sso_consent_denied",
	} {
		state, _ := h.startTest(t, harnessBinding)
		out, err := h.svc.HandleCallback(WithProviderError(h.ctx, providerError), "google", "", state, harnessBinding, h.actor)
		if code(err) != want || !out.Test {
			t.Fatalf("provider error %q: want %s, got %+v %v", providerError, want, out, err)
		}
	}
	got := map[string]int{}
	for _, outcome := range ssoUX1TestedOutcomes(t, h) {
		got[outcome]++
	}
	if got["sso_provider_refused"] != 2 || got["sso_consent_denied"] != 2 || len(got) != 2 {
		t.Fatalf("audit outcomes %v, want two of each", got)
	}

	// Another browser: the provider's error decides nothing, the flow is not used up, nothing is audited.
	state, _ := h.startTest(t, harnessBinding)
	if _, err := h.svc.HandleCallback(WithProviderError(h.ctx, "server_error"), "google", "", state, strings.Repeat("x", 32), h.actor); code(err) != "invalid_state" {
		t.Fatalf("another browser with a provider error: %v", err)
	}
	if _, err := h.svc.HandleCallback(WithProviderError(h.ctx, "server_error"), "google", "", "no-such-state", harnessBinding, h.actor); code(err) != "invalid_state" {
		t.Fatalf("unknown state with a provider error: %v", err)
	}
	if n := len(ssoUX1TestedOutcomes(t, h)); n != 4 {
		t.Fatalf("%d audit rows after two refused callbacks, want still 4", n)
	}
	// The same answer for a sign-in and a link, which write no such row.
	loginState, _ := h.start(t)
	if _, err := h.svc.HandleCallback(WithProviderError(h.ctx, "server_error"), "google", "", loginState, harnessBinding, uuid.Nil); code(err) != "sso_provider_refused" {
		t.Fatalf("sign-in with a provider error: %v", err)
	}
	// A code that arrives with an error is never exchanged, whoever calls the service.
	state, nonce := h.startTest(t, harnessBinding)
	h.idp.mint(h.idp.key, map[string]any{"sub": "s", "email": "a@example.com", "email_verified": true, "nonce": nonce})
	if _, err := h.svc.HandleCallback(WithProviderError(h.ctx, "server_error"), "google", "code", state, harnessBinding, h.actor); code(err) != "sso_provider_refused" {
		t.Fatalf("a code sent with a provider error was used: %v", err)
	}
}
