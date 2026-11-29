package http

import (
	"context"
	"io"
	"log/slog"
	"net/netip"
	"regexp"
	"testing"

	"github.com/google/uuid"
	openapi_types "github.com/oapi-codegen/runtime/types"

	"github.com/tunnexio/tunnex/apps/api/db/sqlc"
	"github.com/tunnexio/tunnex/apps/api/internal/api"
	"github.com/tunnexio/tunnex/apps/api/internal/auth"
	"github.com/tunnexio/tunnex/apps/api/internal/mail"
)

type obsSec1Mailer struct{ sent *[]mail.Message }

func (obsSec1Mailer) Kind() string { return "obs-sec-1" }

func (m obsSec1Mailer) Send(_ context.Context, msg mail.Message) error {
	*m.sent = append(*m.sent, msg)
	return nil
}

type obsSec1Row struct {
	org         *uuid.UUID
	actor       *uuid.UUID
	system      *string
	action      string
	targetType  *string
	targetID    *string
	method      *string
	reason      *string
	address     *string
	previousURL *string
	url         *string
}

func (f *rbac0Fixture) auditRows(t *testing.T, where string, args ...any) []obsSec1Row {
	t.Helper()
	rows, err := f.pool.Query(f.ctx, `SELECT org_id, actor_user_id, actor_system, action, target_type, target_id,
		metadata->>'method', metadata->>'reason', metadata->>'client_address', metadata->>'previous_url', metadata->>'url'
		FROM audit_logs WHERE `+where+` ORDER BY created_at, id`, args...)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []obsSec1Row
	for rows.Next() {
		var r obsSec1Row
		if err = rows.Scan(&r.org, &r.actor, &r.system, &r.action, &r.targetType, &r.targetID, &r.method, &r.reason, &r.address, &r.previousURL, &r.url); err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	if err = rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func (f *rbac0Fixture) cpAdmin(t *testing.T, u sqlc.User) sqlc.User {
	t.Helper()
	if _, err := f.pool.Exec(f.ctx, `UPDATE users SET cp_admin=true WHERE id=$1`, u.ID); err != nil {
		t.Fatal(err)
	}
	out, err := f.q.GetUserByID(f.ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// OBS-SEC-1 D1: the gateway control address belongs to the deployment. An organization's owner or admin
// reads it; only a deployment administrator changes it, and the change is audited with no organization.
func TestOBSSEC1GatewayControlAddressIsADeploymentActAndAudited(t *testing.T) {
	f := newRBAC0Fixture(t, false)
	put := func(u sqlc.User, url string) error {
		_, err := f.server.UpdateGatewayEndpoint(f.as(t, u), api.UpdateGatewayEndpointRequestObject{Body: &api.UpdateGatewayEndpointJSONRequestBody{Url: url}})
		return err
	}
	for name, u := range map[string]sqlc.User{"owner": f.ownerA, "admin": f.adminA, "owner of another organization": f.multi} {
		if err := put(u, "https://gw.attacker.test:8443"); mfaHandlerErrorCode(err) != "gateway_endpoint_admin_required" {
			t.Fatalf("%s changed the deployment's gateway control address: %v", name, err)
		}
	}
	if _, err := f.server.GetGatewayEndpoint(f.as(t, f.ownerA), api.GetGatewayEndpointRequestObject{}); err != nil {
		t.Fatalf("an owner can no longer read the address: %v", err)
	}
	if _, err := f.server.GetGatewayEndpoint(f.as(t, f.memberA), api.GetGatewayEndpointRequestObject{}); mfaHandlerErrorCode(err) != "gateway_endpoint_admin_required" {
		t.Fatalf("a member read the address: %v", err)
	}
	if got := f.auditRows(t, `action='gateway_endpoint.updated'`); len(got) != 0 {
		t.Fatalf("refused changes were audited as changes: %d", len(got))
	}
	var stored int
	if err := f.pool.QueryRow(f.ctx, `SELECT count(*) FROM system_settings WHERE key='gateway_control_url'`).Scan(&stored); err != nil || stored != 0 {
		t.Fatalf("a refused change was stored: %d %v", stored, err)
	}

	operator := f.cpAdmin(t, f.ownerA)
	for _, url := range []string{"https://gw-one.test:8443", "https://gw-one.test:8443", "https://gw-two.test:8443"} {
		if err := put(operator, url); err != nil {
			t.Fatalf("deployment administrator setting %s: %v", url, err)
		}
	}
	got := f.auditRows(t, `action='gateway_endpoint.updated'`)
	// Saving the same address twice is one row.
	if len(got) != 2 {
		t.Fatalf("%d audit rows, want 2", len(got))
	}
	first, second := got[0], got[1]
	if first.org != nil || first.actor == nil || *first.actor != operator.ID || *first.previousURL != "" || *first.url != "https://gw-one.test:8443" {
		t.Fatalf("first row %+v", first)
	}
	if second.org != nil || *second.previousURL != "https://gw-one.test:8443" || *second.url != "https://gw-two.test:8443" {
		t.Fatalf("second row %+v", second)
	}
	if value, err := f.q.GetSystemSetting(f.ctx, gatewayControlSettingKey); err != nil || value != "https://gw-two.test:8443" {
		t.Fatalf("stored %q %v", value, err)
	}
}

// OBS-SEC-1 D2: rows with no organization are readable by a deployment administrator and by nobody else,
// and they stay out of every organization's feed.
func TestOBSSEC1DeploymentAuditFeed(t *testing.T) {
	f := newRBAC0Fixture(t, false)
	operator := f.cpAdmin(t, f.ownerA)
	for _, u := range []sqlc.User{f.adminA, f.multi, f.memberA} {
		if _, err := f.server.ListDeploymentAuditLogs(f.as(t, u), api.ListDeploymentAuditLogsRequestObject{}); mfaHandlerErrorCode(err) != "cp_admin_required" {
			t.Fatalf("%s read the deployment audit feed: %v", u.Email, err)
		}
	}
	for _, url := range []string{"https://a.test:8443", "https://b.test:8443", "https://c.test:8443"} {
		if _, err := f.server.UpdateGatewayEndpoint(f.as(t, operator), api.UpdateGatewayEndpointRequestObject{Body: &api.UpdateGatewayEndpointJSONRequestBody{Url: url}}); err != nil {
			t.Fatal(err)
		}
	}
	// An organization row that must not appear in the deployment feed.
	if _, err := f.pool.Exec(f.ctx, `INSERT INTO audit_logs(org_id, actor_user_id, action) VALUES($1,$2,'org.only')`, f.orgA, operator.ID); err != nil {
		t.Fatal(err)
	}
	list := func(p api.ListDeploymentAuditLogsParams) []api.AuditLogEntry {
		t.Helper()
		resp, err := f.server.ListDeploymentAuditLogs(f.as(t, operator), api.ListDeploymentAuditLogsRequestObject{Params: p})
		if err != nil {
			t.Fatal(err)
		}
		return resp.(api.ListDeploymentAuditLogs200JSONResponse).Body
	}
	all := list(api.ListDeploymentAuditLogsParams{})
	if len(all) != 3 {
		t.Fatalf("%d deployment rows, want 3", len(all))
	}
	for _, e := range all {
		if e.Action != "gateway_endpoint.updated" || e.ActorId == nil || uuid.UUID(*e.ActorId) != operator.ID || e.Details["url"] == nil {
			t.Fatalf("entry %+v", e)
		}
		// No organization's roster holds this feed's actors, so the feed names them.
		if e.ActorEmail == nil || *e.ActorEmail != operator.Email {
			t.Fatalf("the actor is not named: %+v", e.ActorEmail)
		}
	}
	if all[0].Details["url"] != "https://c.test:8443" {
		t.Fatalf("not newest first: %v", all[0].Details)
	}
	// Keyset paging and filters behave as in the organization feed.
	one := 1
	page := list(api.ListDeploymentAuditLogsParams{Limit: &one})
	cursorID := openapi_types.UUID(page[0].Id)
	next := list(api.ListDeploymentAuditLogsParams{Limit: &one, CursorTs: &page[0].CreatedAt, CursorId: &cursorID})
	if len(page) != 1 || len(next) != 1 || next[0].Details["url"] != "https://b.test:8443" {
		t.Fatalf("paging: %+v then %+v", page, next)
	}
	prefix, other := "gateway_endpoint.", "cp_admin."
	if len(list(api.ListDeploymentAuditLogsParams{ActionPrefix: &prefix})) != 3 || len(list(api.ListDeploymentAuditLogsParams{ActionPrefix: &other})) != 0 {
		t.Fatal("the action family filter is not applied")
	}
	if _, err := f.server.ListDeploymentAuditLogs(f.as(t, operator), api.ListDeploymentAuditLogsRequestObject{Params: api.ListDeploymentAuditLogsParams{CursorTs: &page[0].CreatedAt}}); mfaHandlerErrorCode(err) != "invalid_cursor" {
		t.Fatalf("half a cursor: %v", err)
	}
	// An account with no organization signs in: its row is in this feed, findable by target.
	loner, err := f.q.CreateUser(f.ctx, sqlc.CreateUserParams{Email: "loner-" + uuid.NewString()[:8] + "@rbac0.test", Name: "loner"})
	if err != nil {
		t.Fatal(err)
	}
	if err = f.server.auditSignIn(f.ctx, loner.ID, "password"); err != nil {
		t.Fatal(err)
	}
	target := openapi_types.UUID(loner.ID)
	if got := list(api.ListDeploymentAuditLogsParams{TargetId: &target}); len(got) != 1 || got[0].Action != "auth.signed_in" || *got[0].ActorEmail != loner.Email {
		t.Fatalf("target filter: %+v", got)
	}
	// The organization feed is unchanged: its own row, none of the deployment rows.
	resp, err := f.server.ListAuditLogs(f.as(t, operator), api.ListAuditLogsRequestObject{OrgId: f.orgA})
	if err != nil {
		t.Fatal(err)
	}
	org := resp.(api.ListAuditLogs200JSONResponse).Body
	if len(org) != 1 || org[0].Action != "org.only" || org[0].ActorEmail != nil {
		t.Fatalf("organization feed: %+v", org)
	}
}

// OBS-SEC-1 D3: sign-in, failed sign-in, sign-out, password change and password reset are audited, in
// every organization the account belongs to.
func TestOBSSEC1SignInActivityIsAudited(t *testing.T) {
	f := newRBAC0Fixture(t, false)
	var sent []mail.Message
	f.server.auth = auth.NewService(f.pool, obsSec1Mailer{sent: &sent}, "https://rbac0.test", f.store, slog.New(slog.NewTextHandler(io.Discard, nil)))
	from := context.WithValue(f.ctx, requestTransportKey{}, requestTransportState{secure: true, clientAddr: netip.MustParseAddr("203.0.113.7")})
	login := func(email, pw string) error {
		_, err := f.server.Login(from, api.LoginRequestObject{Body: &api.LoginJSONRequestBody{Email: openapi_types.Email(email), Password: pw}})
		return err
	}
	about := func(u sqlc.User, action string) []obsSec1Row {
		return f.auditRows(t, `action=$1 AND target_type='user' AND target_id=$2`, action, u.ID.String())
	}

	// A member of two organizations: one row in each, by the person, with method and address.
	if err := login(f.multi.Email, rbac0Password); err != nil {
		t.Fatal(err)
	}
	in := about(f.multi, "auth.signed_in")
	if len(in) != 2 {
		t.Fatalf("%d sign-in rows for a member of two organizations", len(in))
	}
	orgs := map[uuid.UUID]bool{}
	for _, r := range in {
		if r.org == nil || r.actor == nil || *r.actor != f.multi.ID || r.system != nil || *r.method != "password" || *r.address != "203.0.113.7" {
			t.Fatalf("sign-in row %+v", r)
		}
		orgs[*r.org] = true
	}
	if !orgs[f.orgA] || !orgs[f.orgB] {
		t.Fatalf("organizations %v", orgs)
	}

	// Wrong password: the same answer as before, one system row however many attempts in the minute.
	for i := 0; i < 3; i++ {
		if err := login(f.ownerA.Email, "not-the-password"); mfaHandlerErrorCode(err) != "invalid_credentials" {
			t.Fatalf("wrong password: %v", err)
		}
	}
	failed := about(f.ownerA, "auth.sign_in_failed")
	if len(failed) != 1 || failed[0].actor != nil || *failed[0].system != "sign-in" || *failed[0].reason != "wrong_password" || *failed[0].org != f.orgA || *failed[0].address != "203.0.113.7" {
		t.Fatalf("failed sign-in rows %+v", failed)
	}
	if len(about(f.ownerA, "auth.signed_in")) != 0 {
		t.Fatal("a failed sign-in was recorded as a sign-in")
	}

	// An address with no account leaves nothing: the text is the caller's.
	before := len(f.auditRows(t, `true`))
	if err := login("nobody@obs-sec-1.test", "whatever-password"); mfaHandlerErrorCode(err) != "invalid_credentials" {
		t.Fatalf("unknown account: %v", err)
	}
	if after := len(f.auditRows(t, `true`)); after != before {
		t.Fatalf("an unknown account wrote %d audit rows", after-before)
	}

	// A deactivated account with the right password is refused and recorded with its reason.
	if _, err := f.pool.Exec(f.ctx, `UPDATE users SET status='deactivated' WHERE id=$1`, f.plainA.ID); err != nil {
		t.Fatal(err)
	}
	if err := login(f.plainA.Email, rbac0Password); mfaHandlerErrorCode(err) != "account_deactivated" {
		t.Fatalf("deactivated account: %v", err)
	}
	if got := about(f.plainA, "auth.sign_in_failed"); len(got) != 1 || *got[0].reason != "account_deactivated" {
		t.Fatalf("deactivated sign-in rows %+v", got)
	}

	// An account with no membership: one row with no organization (deployment feed).
	loner, err := f.q.CreateUser(f.ctx, sqlc.CreateUserParams{Email: "loner-" + uuid.NewString()[:8] + "@rbac0.test", Name: "loner"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.pool.Exec(f.ctx, `UPDATE users SET email_verified_at=now(), password_hash=(SELECT password_hash FROM users WHERE id=$2) WHERE id=$1`, loner.ID, f.ownerA.ID); err != nil {
		t.Fatal(err)
	}
	if err = login(loner.Email, rbac0Password); err != nil {
		t.Fatal(err)
	}
	if got := about(loner, "auth.signed_in"); len(got) != 1 || got[0].org != nil {
		t.Fatalf("sign-in rows of an account with no organization: %+v", got)
	}

	// Sign-out.
	if _, err = f.server.Logout(f.as(t, f.adminA), api.LogoutRequestObject{}); err != nil {
		t.Fatal(err)
	}
	if got := about(f.adminA, "auth.signed_out"); len(got) != 1 || *got[0].actor != f.adminA.ID || *got[0].org != f.orgA {
		t.Fatalf("sign-out rows %+v", got)
	}

	// Password change: audited with the change; a refused change is not.
	const next = "a-new-long-password-1"
	change := func(current string) error {
		_, e := f.server.ChangePassword(f.as(t, f.memberA), api.ChangePasswordRequestObject{Body: &api.ChangePasswordJSONRequestBody{CurrentPassword: current, NewPassword: next}})
		return e
	}
	if err = change("not-the-password"); err == nil {
		t.Fatal("a wrong current password changed the password")
	}
	if len(about(f.memberA, "auth.password_changed")) != 0 {
		t.Fatal("a refused password change was audited as a change")
	}
	if err = change(rbac0Password); err != nil {
		t.Fatal(err)
	}
	if got := about(f.memberA, "auth.password_changed"); len(got) != 1 || *got[0].actor != f.memberA.ID {
		t.Fatalf("password change rows %+v", got)
	}

	// Password reset through the emailed link: a system row about the account.
	if _, err = f.server.RequestPasswordReset(from, api.RequestPasswordResetRequestObject{Body: &api.RequestPasswordResetJSONRequestBody{Email: openapi_types.Email(f.adminA.Email)}}); err != nil {
		t.Fatal(err)
	}
	if len(sent) == 0 {
		t.Fatal("no reset mail")
	}
	last := sent[len(sent)-1]
	token := regexp.MustCompile(`token=([A-Za-z0-9_-]{20,})`).FindStringSubmatch(last.Text + last.HTML)
	if token == nil {
		t.Fatal("no reset token in the mail")
	}
	if _, err = f.server.ConfirmPasswordReset(from, api.ConfirmPasswordResetRequestObject{Body: &api.ConfirmPasswordResetJSONRequestBody{Token: "wrong-token", Password: next}}); err == nil {
		t.Fatal("a wrong reset token was accepted")
	}
	if len(about(f.adminA, "auth.password_reset")) != 0 {
		t.Fatal("a refused reset was audited as a reset")
	}
	if _, err = f.server.ConfirmPasswordReset(from, api.ConfirmPasswordResetRequestObject{Body: &api.ConfirmPasswordResetJSONRequestBody{Token: token[1], Password: next}}); err != nil {
		t.Fatal(err)
	}
	if got := about(f.adminA, "auth.password_reset"); len(got) != 1 || got[0].actor != nil || *got[0].system != "sign-in" || *got[0].address != "203.0.113.7" {
		t.Fatalf("password reset rows %+v", got)
	}

	// A member's own view of the audit log now holds their own sign-in activity and nobody else's.
	if err = login(f.memberA.Email, next); err != nil {
		t.Fatal(err)
	}
	resp, err := f.server.ListAuditLogs(f.as(t, f.memberA), api.ListAuditLogsRequestObject{OrgId: f.orgA})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, e := range resp.(api.ListAuditLogs200JSONResponse).Body {
		if e.ActorId == nil || uuid.UUID(*e.ActorId) != f.memberA.ID {
			t.Fatalf("a member saw a row that is not theirs: %+v", e)
		}
		seen[e.Action] = true
	}
	if !seen["auth.signed_in"] || !seen["auth.password_changed"] {
		t.Fatalf("a member's own view: %v", seen)
	}
}

// OBS-SEC-1 D3: a sign-in that cannot be recorded is refused, and no session is created.
func TestOBSSEC1SignInWithoutAnAuditRowIsRefused(t *testing.T) {
	f := newRBAC0Fixture(t, false)
	f.server.auth = auth.NewService(f.pool, obsSec1Mailer{sent: new([]mail.Message)}, "https://rbac0.test", f.store, slog.New(slog.NewTextHandler(io.Discard, nil)))
	// The audit log refuses the sign-in row; everything else about the sign-in is healthy.
	if _, err := f.pool.Exec(f.ctx, `ALTER TABLE audit_logs ADD CONSTRAINT obssec1_no_sign_in CHECK (action <> 'auth.signed_in')`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = f.pool.Exec(context.Background(), `ALTER TABLE audit_logs DROP CONSTRAINT IF EXISTS obssec1_no_sign_in`)
	})
	_, err := f.server.Login(f.ctx, api.LoginRequestObject{Body: &api.LoginJSONRequestBody{Email: openapi_types.Email(f.ownerA.Email), Password: rbac0Password}})
	if mfaHandlerErrorCode(err) != "sign_in_unavailable" {
		t.Fatalf("an unrecorded sign-in: %v", err)
	}
}
