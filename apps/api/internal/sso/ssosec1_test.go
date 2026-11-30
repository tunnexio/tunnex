package sso

import (
	"context"
	"net/url"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/tunnexio/tunnex/apps/api/db/sqlc"
)

// SSO-SEC-1: Google and Microsoft sign-in is tied to the provider's own identifier. Every test runs the
// real service against a real database, Redis flow state and a signing fake identity provider.

type ssoSEC1Account struct {
	email      string
	password   bool
	unverified bool
	cpAdmin    bool
	recorded   bool // listed by the upgrade as having had no password (D4 condition 1)
	status     string
	orgs       map[uuid.UUID]string
}

func (h *flowHarness) exec(t *testing.T, sql string, args ...any) {
	t.Helper()
	if _, err := h.tx.Exec(h.ctx, sql, args...); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

func (h *flowHarness) count(t *testing.T, sql string, args ...any) int {
	t.Helper()
	var n int
	if err := h.tx.QueryRow(h.ctx, sql, args...).Scan(&n); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
	return n
}

func (h *flowHarness) newOrg(t *testing.T) uuid.UUID {
	t.Helper()
	org := uuid.New()
	h.exec(t, "INSERT INTO organizations (id,name,slug) VALUES ($1,'Other',$2)", org, "ssosec1-"+org.String())
	return org
}

func (h *flowHarness) account(t *testing.T, a ssoSEC1Account) uuid.UUID {
	t.Helper()
	id := uuid.New()
	if a.email == "" {
		a.email = id.String() + "@example.com"
	}
	if a.status == "" {
		a.status = "active"
	}
	h.exec(t, "INSERT INTO users (id,email,name,status,cp_admin) VALUES ($1,$2,'Person',$3,$4)", id, a.email, a.status, a.cpAdmin)
	if !a.unverified {
		h.exec(t, "UPDATE users SET email_verified_at=now() WHERE id=$1", id)
	}
	if a.password {
		h.exec(t, "UPDATE users SET password_hash='not-a-real-hash' WHERE id=$1", id)
	}
	if a.recorded {
		h.exec(t, "INSERT INTO sso_legacy_attach_candidates (user_id) VALUES ($1)", id)
	}
	for org, role := range a.orgs {
		h.exec(t, "INSERT INTO memberships (org_id,user_id,role) VALUES ($1,$2,$3)", org, id, role)
	}
	return id
}

// configure enables a provider for the harness organization. The fake identity provider issues for
// client "test-client".
func (h *flowHarness) configure(t *testing.T, provider string, domains []string) {
	t.Helper()
	tenant := ""
	if provider == "microsoft" {
		tenant = "tenant-of-organization-a"
	}
	if err := h.svc.configs.Set(h.ctx, h.actor, h.org, provider, "test-client", "secret", tenant, true, domains); err != nil {
		t.Fatalf("configure %s: %v", provider, err)
	}
}

// signIn runs one whole sign-in from the starting browser with the claims the provider asserts.
func (h *flowHarness) signIn(t *testing.T, provider string, claims map[string]any) (LoginResult, error) {
	t.Helper()
	state, nonce := h.startProvider(t, provider)
	claims["nonce"] = nonce
	h.idp.mint(h.idp.key, claims)
	return h.svc.HandleCallback(h.ctx, provider, "code", state, harnessBinding, uuid.Nil)
}

func (h *flowHarness) identities(t *testing.T, user uuid.UUID) int {
	t.Helper()
	return h.count(t, "SELECT count(*) FROM sso_provider_identities WHERE user_id=$1", user)
}

func google(sub, email string) map[string]any {
	return map[string]any{"sub": sub, "email": email, "email_verified": true, "name": "N"}
}

// The attack of finding 1. Organization A's administrator configures Microsoft and makes the tenant
// assert the email of another organization's owner and of a deployment administrator. Before SSO-SEC-1
// the callback returned those accounts.
func TestSSOSEC1AttackAnotherOrganizationsOwnerAndADeploymentAdministrator(t *testing.T) {
	h := newFlowHarness(t)
	h.configure(t, "microsoft", nil)
	orgB := h.newOrg(t)
	victims := map[string]uuid.UUID{
		"owner of organization B":                        h.account(t, ssoSEC1Account{email: "owner@company-b.example", password: true, orgs: map[uuid.UUID]string{orgB: "owner"}}),
		"owner of B without a password":                  h.account(t, ssoSEC1Account{email: "sso-owner@company-b.example", recorded: true, orgs: map[uuid.UUID]string{orgB: "owner"}}),
		"deployment administrator":                       h.account(t, ssoSEC1Account{email: "root@deployment.example", password: true, cpAdmin: true}),
		"deployment administrator who is a member of A":  h.account(t, ssoSEC1Account{email: "root-a@deployment.example", recorded: true, cpAdmin: true, orgs: map[uuid.UUID]string{h.org: "member"}}),
		"owner of B who is also a member of A":           h.account(t, ssoSEC1Account{email: "both@company-b.example", recorded: true, orgs: map[uuid.UUID]string{orgB: "owner", h.org: "member"}}),
		"owner of A who signs in with a password":        h.account(t, ssoSEC1Account{email: "owner@company-a.example", password: true, recorded: true, orgs: map[uuid.UUID]string{h.org: "owner"}}),
		"member of A who signs in through a connection":  h.account(t, ssoSEC1Account{email: "okta@company-a.example", recorded: true, orgs: map[uuid.UUID]string{h.org: "admin"}}),
		"member of A the upgrade did not record":         h.account(t, ssoSEC1Account{email: "later@company-a.example", orgs: map[uuid.UUID]string{h.org: "member"}}),
		"deactivated owner of B":                         h.account(t, ssoSEC1Account{email: "gone@company-b.example", password: true, status: "deactivated", orgs: map[uuid.UUID]string{orgB: "owner"}}),
		"owner of B whose email is not verified locally": h.account(t, ssoSEC1Account{email: "new@company-b.example", password: true, unverified: true, orgs: map[uuid.UUID]string{orgB: "owner"}}),
	}
	connection := uuid.New()
	h.exec(t, `INSERT INTO sso_connections(id,org_id,name,provider,issuer_url,client_id,client_secret_sealed,enabled,revision,tested_revision) VALUES($1,$2,'Okta','okta','https://okta.example','c','x',true,1,1)`, connection, h.org)
	h.exec(t, `INSERT INTO sso_connection_identities(connection_id,issuer_url,subject,user_id) VALUES($1,'https://okta.example','00u',$2)`, connection, victims["member of A who signs in through a connection"])

	users := h.count(t, "SELECT count(*) FROM users")
	memberships := h.count(t, "SELECT count(*) FROM memberships")
	for name, victim := range victims {
		var email string
		if err := h.tx.QueryRow(h.ctx, "SELECT email FROM users WHERE id=$1", victim).Scan(&email); err != nil {
			t.Fatal(err)
		}
		for how, claims := range map[string]map[string]any{
			// What a tenant administrator can do: set the free-text email attribute.
			"email attribute": {"sub": "pairwise-" + name, "oid": "attacker-object-" + name, "preferred_username": "attacker@evil.onmicrosoft.com", "email": email},
			// Even a sign-in name equal to the victim's address must not attach the account.
			"sign-in name": {"sub": "pairwise2-" + name, "oid": "attacker-object2-" + name, "preferred_username": email},
		} {
			out, err := h.signIn(t, "microsoft", claims)
			if err == nil || out.UserID != uuid.Nil || out.AppAuthEpoch != 0 {
				t.Fatalf("%s by %s: the callback returned an account (%s) err=%v", name, how, out.UserID, err)
			}
			switch code(err) {
			case "sso_link_required", "sso_membership_required", "unverified_local_exists":
			default:
				t.Fatalf("%s by %s: refused with %q, want a link or membership refusal", name, how, code(err))
			}
			if h.identities(t, victim) != 0 {
				t.Fatalf("%s by %s: an identity was bound to the victim", name, how)
			}
		}
	}
	if got := h.count(t, "SELECT count(*) FROM memberships"); got != memberships {
		t.Fatalf("a refused sign-in changed memberships: %d -> %d", memberships, got)
	}
	// Nothing was created either: not from a victim's email, and not a second account beside it.
	if got := h.count(t, "SELECT count(*) FROM users"); got != users {
		t.Fatalf("refused sign-ins created accounts: %d -> %d", users, got)
	}
}

// D1: once bound, the person is found by the provider's identifier. The email in the token is not used.
func TestSSOSEC1BoundIdentityIsFoundBySubjectNotByEmail(t *testing.T) {
	h := newFlowHarness(t)
	other := h.account(t, ssoSEC1Account{email: "colleague@example.com", password: true, orgs: map[uuid.UUID]string{h.org: "owner"}})
	first, err := h.signIn(t, "google", google("google-1", "new@example.com"))
	if err != nil || first.UserID == uuid.Nil || first.AppAuthEpoch <= 0 {
		t.Fatalf("first sign-in: %+v %v", first, err)
	}
	if h.identities(t, first.UserID) != 1 {
		t.Fatal("the subject was not recorded on the first sign-in")
	}
	// The same subject now arrives with a colleague's email: still the first person.
	again, err := h.signIn(t, "google", google("google-1", "colleague@example.com"))
	if err != nil || again.UserID != first.UserID {
		t.Fatalf("bound sign-in followed the email: got %s want %s err=%v", again.UserID, first.UserID, err)
	}
	// Another subject with the first person's email is not that person.
	if out, err := h.signIn(t, "google", google("google-2", "new@example.com")); code(err) != "sso_link_required" || out.UserID != uuid.Nil {
		t.Fatalf("second subject with a bound person's email: %+v %v", out, err)
	}
	if h.identities(t, other) != 0 {
		t.Fatal("the colleague was bound")
	}
	// The issuer is part of the key: the same subject from another issuer matches nothing.
	h.exec(t, "UPDATE sso_provider_identities SET issuer='https://another-tenant.example' WHERE user_id=$1", first.UserID)
	if out, err := h.signIn(t, "google", google("google-1", "new@example.com")); code(err) != "sso_link_required" || out.UserID != uuid.Nil {
		t.Fatalf("identity of another issuer signed in: %+v %v", out, err)
	}
}

// D4: what happens on the first sign-in for an email that already has an account. This replaces
// TestDecideLinkMatrix.
func TestSSOSEC1FirstSignInOfAnExistingAccount(t *testing.T) {
	h := newFlowHarness(t)
	orgB := h.newOrg(t)
	here := map[uuid.UUID]string{h.org: "member"}
	cases := []struct {
		name     string
		account  ssoSEC1Account
		verified bool
		prepare  func(uuid.UUID)
		want     string // "" = attached
	}{
		{name: "recorded, no password, this organization only", account: ssoSEC1Account{recorded: true, orgs: here}, verified: true},
		{name: "has a password", account: ssoSEC1Account{recorded: true, password: true, orgs: here}, verified: true, want: "sso_link_required"},
		{name: "not recorded by the upgrade", account: ssoSEC1Account{orgs: here}, verified: true, want: "sso_link_required"},
		{name: "deployment administrator", account: ssoSEC1Account{recorded: true, cpAdmin: true, orgs: here}, verified: true, want: "sso_link_required"},
		{name: "member of another organization too", account: ssoSEC1Account{recorded: true, orgs: map[uuid.UUID]string{h.org: "member", orgB: "member"}}, verified: true, want: "sso_link_required"},
		{name: "not a member here", account: ssoSEC1Account{recorded: true, orgs: map[uuid.UUID]string{orgB: "member"}}, verified: true, want: "sso_membership_required"},
		{name: "no membership at all", account: ssoSEC1Account{recorded: true}, verified: true, want: "sso_membership_required"},
		{name: "membership here is revoked", account: ssoSEC1Account{recorded: true, orgs: here}, verified: true, want: "sso_membership_required", prepare: func(id uuid.UUID) {
			h.exec(t, "UPDATE memberships SET access_revoked_at=now() WHERE user_id=$1", id)
		}},
		{name: "already has an identity of another provider", account: ssoSEC1Account{recorded: true, orgs: here}, verified: true, want: "sso_link_required", prepare: func(id uuid.UUID) {
			h.exec(t, "INSERT INTO sso_provider_identities(org_id,provider,issuer,subject,user_id) VALUES($1,'microsoft','https://login.example','oid',$2)", h.org, id)
		}},
		{name: "local email not verified", account: ssoSEC1Account{recorded: true, unverified: true, orgs: here}, verified: true, want: "unverified_local_exists"},
		{name: "provider did not verify the email", account: ssoSEC1Account{recorded: true, orgs: here}, verified: false, want: "idp_email_unverified"},
		{name: "deactivated", account: ssoSEC1Account{recorded: true, status: "deactivated", orgs: here}, verified: true, want: "account_deactivated"},
	}
	for i, c := range cases {
		id := h.account(t, c.account)
		if c.prepare != nil {
			c.prepare(id)
		}
		before := h.identities(t, id)
		sub := "first-" + strings.Repeat("x", i+1)
		out, err := h.signIn(t, "google", map[string]any{"sub": sub, "email": id.String() + "@example.com", "email_verified": c.verified})
		if c.want != "" {
			if code(err) != c.want || out.UserID != uuid.Nil {
				t.Fatalf("%s: got %+v %v, want %s", c.name, out, err, c.want)
			}
			if h.identities(t, id) != before {
				t.Fatalf("%s: a refused sign-in bound an identity", c.name)
			}
			continue
		}
		if err != nil || out.UserID != id || out.AppAuthEpoch <= 0 {
			t.Fatalf("%s: not attached: %+v %v", c.name, out, err)
		}
		if h.identities(t, id) != 1 || h.count(t, "SELECT count(*) FROM sso_legacy_attach_candidates WHERE user_id=$1", id) != 0 {
			t.Fatalf("%s: the identity was not bound once", c.name)
		}
		// Once. Another subject with the same email is never attached again.
		if again, err := h.signIn(t, "google", map[string]any{"sub": sub + "-other", "email": id.String() + "@example.com", "email_verified": true}); code(err) != "sso_link_required" || again.UserID != uuid.Nil {
			t.Fatalf("%s: attached a second subject: %+v %v", c.name, again, err)
		}
		if again, err := h.signIn(t, "google", map[string]any{"sub": sub, "email": "anything@example.com", "email_verified": true}); err != nil || again.UserID != id {
			t.Fatalf("%s: the bound subject no longer signs in: %+v %v", c.name, again, err)
		}
	}
}

// D2, D10: a bound sign-in needs an active account and active membership, and a refusal is recorded.
func TestSSOSEC1BoundSignInNeedsAnActiveAccountAndMembership(t *testing.T) {
	h := newFlowHarness(t)
	first, err := h.signIn(t, "google", google("g-bound", "person@example.com"))
	if err != nil {
		t.Fatal(err)
	}
	h.exec(t, "UPDATE users SET status='deactivated' WHERE id=$1", first.UserID)
	out, err := h.signIn(t, "google", google("g-bound", "person@example.com"))
	if code(err) != "account_deactivated" || out.UserID != uuid.Nil || out.AppAuthEpoch != 0 {
		t.Fatalf("deactivated account: %+v %v", out, err)
	}
	if !strings.Contains(err.Error(), "this account has been deactivated") {
		t.Fatalf("not the sentence password sign-in gives: %v", err)
	}
	if h.count(t, "SELECT count(*) FROM audit_logs WHERE action='auth.sign_in_failed' AND target_id=$1 AND metadata->>'reason'='account_deactivated'", first.UserID.String()) != 1 {
		t.Fatal("the refusal was not recorded in the sign-in history")
	}
	h.exec(t, "UPDATE users SET status='active' WHERE id=$1", first.UserID)

	h.exec(t, "UPDATE memberships SET access_revoked_at=now() WHERE user_id=$1", first.UserID)
	if out, err := h.signIn(t, "google", google("g-bound", "person@example.com")); code(err) != "sso_membership_required" || out.UserID != uuid.Nil {
		t.Fatalf("revoked member: %+v %v", out, err)
	}
	h.exec(t, "DELETE FROM memberships WHERE user_id=$1", first.UserID)
	if out, err := h.signIn(t, "google", google("g-bound", "person@example.com")); code(err) != "sso_membership_required" || out.UserID != uuid.Nil {
		t.Fatalf("removed member: %+v %v", out, err)
	}
	if h.count(t, "SELECT count(*) FROM memberships WHERE user_id=$1", first.UserID) != 0 {
		t.Fatal("a sign-in added a removed person back to the organization")
	}
	h.exec(t, "UPDATE users SET deleted_at=now() WHERE id=$1", first.UserID)
	if out, err := h.signIn(t, "google", google("g-bound", "person@example.com")); code(err) != "account_deactivated" || out.UserID != uuid.Nil {
		t.Fatalf("deleted account: %+v %v", out, err)
	}
}

// D6: the Microsoft sign-in name is the email. The email attribute only finds an account made from it.
func TestSSOSEC1MicrosoftUsesTheSignInName(t *testing.T) {
	h := newFlowHarness(t)
	h.configure(t, "microsoft", nil)
	// A new person: the account is made under the sign-in name, never under the email attribute.
	out, err := h.signIn(t, "microsoft", map[string]any{"sub": "p1", "oid": "o1", "preferred_username": "Ann@Corp.Example", "email": "ceo@other-company.example", "name": "Ann"})
	if err != nil || out.UserID == uuid.Nil {
		t.Fatalf("new Microsoft person: %+v %v", out, err)
	}
	var email string
	if err := h.tx.QueryRow(h.ctx, "SELECT email FROM users WHERE id=$1", out.UserID).Scan(&email); err != nil || email != "ann@corp.example" {
		t.Fatalf("account email %q, want the sign-in name", email)
	}
	if h.count(t, "SELECT count(*) FROM users WHERE email='ceo@other-company.example'") != 0 {
		t.Fatal("an account was created from the email attribute")
	}
	if h.count(t, "SELECT count(*) FROM sso_provider_identities WHERE user_id=$1 AND subject='o1' AND provider='microsoft' AND org_id=$2", out.UserID, h.org) != 1 {
		t.Fatal("the directory object id is not the bound subject")
	}
	// The client is replaced (a new pairwise sub), the object id stays: still the same person.
	if again, err := h.signIn(t, "microsoft", map[string]any{"sub": "p1-new-client", "oid": "o1", "preferred_username": "renamed@corp.example"}); err != nil || again.UserID != out.UserID {
		t.Fatalf("same object id after a client change: %+v %v", again, err)
	}

	// An account made before the upgrade from the email attribute is found and attached, not doubled.
	old := h.account(t, ssoSEC1Account{email: "bob@corp.example", recorded: true, orgs: map[uuid.UUID]string{h.org: "member"}})
	users := h.count(t, "SELECT count(*) FROM users")
	got, err := h.signIn(t, "microsoft", map[string]any{"sub": "p2", "oid": "o2", "preferred_username": "bob@corp.onmicrosoft.com", "email": "Bob@Corp.Example"})
	if err != nil || got.UserID != old {
		t.Fatalf("account under the old email attribute: %+v %v", got, err)
	}
	if h.count(t, "SELECT count(*) FROM users") != users {
		t.Fatal("a second account was created for a person who had one")
	}
}

// D7: the Google domain list.
func TestSSOSEC1GoogleAllowedDomains(t *testing.T) {
	h := newFlowHarness(t) // the harness lists example.com
	if out, err := h.signIn(t, "google", google("g-out", "someone@gmail.com")); code(err) != "sso_domain_not_allowed" || out.UserID != uuid.Nil {
		t.Fatalf("outside the list: %+v %v", out, err)
	}
	if out, err := h.signIn(t, "google", google("g-sub", "someone@sub.example.com")); code(err) != "sso_domain_not_allowed" || out.UserID != uuid.Nil {
		t.Fatalf("a subdomain is not the listed domain: %+v %v", out, err)
	}
	member, err := h.signIn(t, "google", google("g-in", "Member@Example.com"))
	if err != nil || member.UserID == uuid.Nil {
		t.Fatalf("inside the list: %+v %v", member, err)
	}
	// With a list, a bound person whose Google email is outside it is refused too.
	if out, err := h.signIn(t, "google", google("g-in", "member@gmail.com")); code(err) != "sso_domain_not_allowed" || out.UserID != uuid.Nil {
		t.Fatalf("bound person outside the list: %+v %v", out, err)
	}

	// An empty list: members keep signing in, nobody new is added. This is what an existing
	// configuration has after the upgrade.
	h.configure(t, "google", nil)
	users := h.count(t, "SELECT count(*) FROM users")
	if out, err := h.signIn(t, "google", google("g-new", "stranger@gmail.com")); code(err) != "sso_membership_required" || out.UserID != uuid.Nil {
		t.Fatalf("empty list admitted a new person: %+v %v", out, err)
	}
	if h.count(t, "SELECT count(*) FROM users") != users {
		t.Fatal("empty list created an account")
	}
	if out, err := h.signIn(t, "google", google("g-in", "member@gmail.com")); err != nil || out.UserID != member.UserID {
		t.Fatalf("empty list locked out a member: %+v %v", out, err)
	}
	old := h.account(t, ssoSEC1Account{recorded: true, orgs: map[uuid.UUID]string{h.org: "member"}})
	if out, err := h.signIn(t, "google", google("g-old", old.String()+"@example.com")); err != nil || out.UserID != old {
		t.Fatalf("empty list locked out a member from before the upgrade: %+v %v", out, err)
	}

	// The list itself.
	if got, err := NormalizeAllowedDomains("google", []string{" @Example.COM ", "example.com", "", "corp.example"}); err != nil || len(got) != 2 || got[0] != "example.com" || got[1] != "corp.example" {
		t.Fatalf("normalized list: %v %v", got, err)
	}
	for _, bad := range []string{"example", "*.example.com", "a@b.com", "http://example.com", "exa mple.com"} {
		if _, err := NormalizeAllowedDomains("google", []string{bad}); code(err) != "invalid_allowed_domains" {
			t.Fatalf("domain %q accepted: %v", bad, err)
		}
	}
	if _, err := NormalizeAllowedDomains("microsoft", []string{"example.com"}); code(err) != "invalid_allowed_domains" {
		t.Fatalf("Microsoft accepted a domain list: %v", err)
	}
	if got, err := NormalizeAllowedDomains("microsoft", nil); err != nil || got == nil || len(got) != 0 {
		t.Fatalf("empty list must be stored as an empty list: %v %v", got, err)
	}
	view, err := h.svc.configs.View(h.ctx, h.org, "google")
	if err != nil || len(view.AllowedDomains) != 0 {
		t.Fatalf("view after clearing the list: %+v %v", view, err)
	}
}

// D8: the callback completes only in the browser that started the flow.
func TestSSOSEC1FlowIsTiedToTheBrowser(t *testing.T) {
	h := newFlowHarness(t)
	if _, err := h.svc.StartLogin(h.ctx, h.org, "google", "", ""); code(err) != "invalid_state" {
		t.Fatalf("a flow started without a browser binding: %v", err)
	}
	state, nonce := h.start(t)
	h.idp.mint(h.idp.key, map[string]any{"sub": "g-csrf", "email": "csrf@example.com", "email_verified": true, "nonce": nonce})
	for _, wrong := range []string{"", strings.Repeat("z", 32), harnessBinding[:31]} {
		out, err := h.svc.HandleCallback(h.ctx, "google", "code", state, wrong, uuid.Nil)
		if code(err) != "invalid_state" || out.UserID != uuid.Nil {
			t.Fatalf("another browser completed the flow (binding %q): %+v %v", wrong, out, err)
		}
	}
	if h.count(t, "SELECT count(*) FROM users WHERE email='csrf@example.com'") != 0 {
		t.Fatal("a refused callback created the account")
	}
	// The other browser did not use the flow up: the person who started it still finishes.
	out, err := h.svc.HandleCallback(h.ctx, "google", "code", state, harnessBinding, uuid.Nil)
	if err != nil || out.UserID == uuid.Nil {
		t.Fatalf("the starting browser could not finish: %+v %v", out, err)
	}
	if _, err := h.svc.HandleCallback(h.ctx, "google", "code", state, harnessBinding, uuid.Nil); code(err) != "invalid_state" {
		t.Fatalf("replay: %v", err)
	}
	// A cancelled sign-in has no code: refused with a code the login page explains, and the flow is spent.
	state, _ = h.start(t)
	if _, err := h.svc.HandleCallback(h.ctx, "google", "", state, harnessBinding, uuid.Nil); code(err) != "sso_consent_denied" {
		t.Fatalf("cancelled sign-in: %v", err)
	}
	// A provider that was disabled during the round trip signs nobody in.
	state, nonce = h.start(t)
	h.exec(t, "UPDATE sso_configs SET enabled=false WHERE org_id=$1", h.org)
	h.idp.mint(h.idp.key, map[string]any{"sub": "g-csrf", "email": "csrf@example.com", "email_verified": true, "nonce": nonce})
	if out, err := h.svc.HandleCallback(h.ctx, "google", "code", state, harnessBinding, uuid.Nil); err == nil || out.UserID != uuid.Nil {
		t.Fatalf("disabled provider completed a sign-in: %+v %v", out, err)
	}
}

// D5: the people D4 refuses link their identity while signed in.
func TestSSOSEC1LinkWhileSignedIn(t *testing.T) {
	h := newFlowHarness(t)
	orgB := h.newOrg(t)
	owner := h.account(t, ssoSEC1Account{email: "owner@example.com", password: true, cpAdmin: true, orgs: map[uuid.UUID]string{h.org: "owner", orgB: "owner"}})
	other := h.account(t, ssoSEC1Account{email: "other@example.com", password: true, orgs: map[uuid.UUID]string{h.org: "member"}})
	outsider := h.account(t, ssoSEC1Account{email: "outsider@example.com", password: true, orgs: map[uuid.UUID]string{orgB: "member"}})

	link := func(actor, session uuid.UUID, binding string, claims map[string]any) (LoginResult, error) {
		t.Helper()
		authURL, err := h.svc.StartLink(h.ctx, h.org, "google", actor, harnessBinding)
		if err != nil {
			t.Fatalf("StartLink: %v", err)
		}
		u, _ := url.Parse(authURL)
		claims["nonce"] = u.Query().Get("nonce")
		h.idp.mint(h.idp.key, claims)
		return h.svc.HandleCallback(h.ctx, "google", "code", u.Query().Get("state"), binding, session)
	}
	if _, err := h.svc.StartLink(h.ctx, h.org, "google", uuid.Nil, harnessBinding); err == nil {
		t.Fatal("a link flow started without a signed-in person")
	}
	// Before linking the owner is refused at sign-in.
	if out, err := h.signIn(t, "google", google("g-owner", "owner@example.com")); code(err) != "sso_link_required" || out.UserID != uuid.Nil {
		t.Fatalf("owner before linking: %+v %v", out, err)
	}
	// The callback must come from the same signed-in account, in the same browser.
	for name, attempt := range map[string]struct {
		session uuid.UUID
		binding string
		want    string
	}{
		"no session":      {uuid.Nil, harnessBinding, "sso_test_stale"},
		"another account": {other, harnessBinding, "sso_test_stale"},
		"another browser": {owner, strings.Repeat("q", 32), "invalid_state"},
	} {
		out, err := link(owner, attempt.session, attempt.binding, google("g-owner", "owner@example.com"))
		if code(err) != attempt.want || out.UserID != uuid.Nil {
			t.Fatalf("%s: %+v %v", name, out, err)
		}
	}
	// The provider identity must be the account's own email.
	if out, err := link(owner, owner, harnessBinding, google("g-someone", "someone@example.com")); code(err) != "sso_link_required" || !out.Link {
		t.Fatalf("link with another email: %+v %v", out, err)
	}
	if out, err := link(owner, owner, harnessBinding, map[string]any{"sub": "g-owner", "email": "owner@example.com", "email_verified": false}); code(err) != "idp_email_unverified" || !out.Link {
		t.Fatalf("link with an unverified provider email: %+v %v", out, err)
	}
	if out, err := link(outsider, outsider, harnessBinding, google("g-outsider", "outsider@example.com")); code(err) != "forbidden" || !out.Link {
		t.Fatalf("a person who is not a member linked: %+v %v", out, err)
	}
	if h.identities(t, owner)+h.identities(t, outsider) != 0 {
		t.Fatal("a refused link bound an identity")
	}

	out, err := link(owner, owner, harnessBinding, google("g-owner", "Owner@Example.com"))
	if err != nil || !out.Link || out.OrgID != h.org || out.Provider != "google" || out.UserID != uuid.Nil || out.AppAuthEpoch != 0 {
		t.Fatalf("link: %+v %v", out, err)
	}
	if h.count(t, "SELECT count(*) FROM audit_logs WHERE action='sso.identity_linked' AND actor_user_id=$1", owner) != 1 {
		t.Fatal("the link was not audited")
	}
	// Now the owner signs in with Google, found by the subject.
	if in, err := h.signIn(t, "google", google("g-owner", "owner@example.com")); err != nil || in.UserID != owner {
		t.Fatalf("owner after linking: %+v %v", in, err)
	}
	// A subject that belongs to one account cannot be linked to another.
	h.exec(t, "UPDATE users SET email='owner-old@example.com' WHERE id=$1", owner)
	h.exec(t, "UPDATE users SET email='owner@example.com' WHERE id=$1", other)
	if out, err := link(other, other, harnessBinding, google("g-owner", "owner@example.com")); code(err) != "sso_link_required" || h.identities(t, other) != 0 {
		t.Fatalf("a bound subject was linked to a second account: %+v %v", out, err)
	}
	// Linking again replaces the person's own earlier identity (the tenant or account changed).
	if _, err := link(other, other, harnessBinding, google("g-other-1", "owner@example.com")); err != nil {
		t.Fatal(err)
	}
	if _, err := link(other, other, harnessBinding, google("g-other-2", "owner@example.com")); err != nil {
		t.Fatal(err)
	}
	if h.identities(t, other) != 1 || h.count(t, "SELECT count(*) FROM sso_provider_identities WHERE user_id=$1 AND subject='g-other-2'", other) != 1 {
		t.Fatal("linking again did not replace the earlier identity")
	}
	if in, err := h.signIn(t, "google", google("g-other-1", "owner@example.com")); err == nil || in.UserID != uuid.Nil {
		t.Fatalf("the replaced identity still signs in: %+v %v", in, err)
	}

	links, err := h.svc.ProviderLinks(h.ctx, h.org, other)
	if err != nil || len(links) != 1 || links[0].Provider != "google" || !links[0].Linked {
		t.Fatalf("provider links of a linked member: %+v %v", links, err)
	}
	h.configure(t, "microsoft", nil)
	links, err = h.svc.ProviderLinks(h.ctx, h.org, outsider)
	if err != nil || len(links) != 2 || links[0].Linked || links[1].Linked {
		t.Fatalf("provider links of a person with none: %+v %v", links, err)
	}
	if links, err = h.svc.ProviderLinks(h.ctx, orgB, owner); err != nil || len(links) != 0 {
		t.Fatalf("an organization without SSO lists providers: %+v %v", links, err)
	}
}

// D10: the connections callback refuses a deactivated account as well.
func TestSSOSEC1ConnectionRefusesADeactivatedAccount(t *testing.T) {
	h := newFlowHarness(t)
	uid, connection := uuid.New(), uuid.New()
	email := uid.String() + "@example.com"
	h.exec(t, `INSERT INTO users(id,email,name,email_verified_at) VALUES($1,$2,'Person',now())`, uid, email)
	h.exec(t, `INSERT INTO memberships(org_id,user_id,role) VALUES($1,$2,'member')`, h.org, uid)
	h.exec(t, `INSERT INTO sso_connections(id,org_id,name,provider,issuer_url,client_id,client_secret_sealed,enabled,revision,tested_revision) VALUES($1,$2,'Company','oidc',$3,'test-client','test',true,1,1)`, connection, h.org, h.idp.issuer())
	h.exec(t, `INSERT INTO sso_connection_identities(connection_id,issuer_url,subject,user_id) VALUES($1,$2,'subject-1',$3)`, connection, h.idp.issuer(), uid)
	h.svc.connectionFactory = func(ctx context.Context, c sqlc.SsoConnection) (Provider, error) {
		return newCustomProviderWithClient(ctx, h.idp.issuer(), c.ClientID, "test", h.svc.ConnectionCallbackURL(), h.idp.server.Client())
	}
	login := func() (ConnectionResult, error) {
		authURL, err := h.svc.StartConnection(h.ctx, uuid.Nil, connection, uuid.Nil, false, false, harnessBinding)
		if err != nil {
			t.Fatal(err)
		}
		u, _ := url.Parse(authURL)
		h.idp.mint(h.idp.key, map[string]any{"sub": "subject-1", "email": email, "email_verified": true, "nonce": u.Query().Get("nonce")})
		return h.svc.CompleteConnection(h.ctx, "code", u.Query().Get("state"), harnessBinding, uuid.Nil)
	}
	if out, err := login(); err != nil || out.UserID != uid {
		t.Fatalf("active account: %+v %v", out, err)
	}
	h.exec(t, "UPDATE users SET status='deactivated' WHERE id=$1", uid)
	out, err := login()
	if code(err) != "account_deactivated" || out.UserID != uuid.Nil || out.AppAuthEpoch != 0 {
		t.Fatalf("deactivated account through a connection: %+v %v", out, err)
	}
	if h.count(t, "SELECT count(*) FROM audit_logs WHERE action='auth.sign_in_failed' AND target_id=$1", uid.String()) != 1 {
		t.Fatal("the refusal was not recorded in the sign-in history")
	}
}
