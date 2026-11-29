package http

import (
	"testing"

	openapi_types "github.com/oapi-codegen/runtime/types"

	"github.com/tunnexio/tunnex/apps/api/db/sqlc"
	"github.com/tunnexio/tunnex/apps/api/internal/api"
)

// RBAC-2 D1: the factor is account-wide, so a person who administers another organization is out of reach
// of this organization's admins and Helpdesk; only a deployment administrator may reset them.
func TestRBAC2MFAResetRespectsStandingInOtherOrganizations(t *testing.T) {
	f := newRBAC0Fixture(t, true)
	pw := rbac0Password
	body := &api.AdminResetMfaJSONRequestBody{CurrentPassword: &pw}
	// multi is a plain member of A and the owner of B.
	for name, u := range map[string]sqlc.User{"admin": f.adminA, "owner": f.ownerA} {
		_, err := f.server.AdminResetMfa(f.as(t, u), api.AdminResetMfaRequestObject{OrgId: f.orgA, UserId: f.multi.ID, Body: body})
		if mfaHandlerErrorCode(err) != "forbidden" {
			t.Fatalf("%s of A resetting the owner of B: %v", name, err)
		}
	}

	// Helpdesk in A is refused for the same person, and for any admin-grade role in the other organization.
	if _, err := f.pool.Exec(f.ctx, `UPDATE memberships SET role='helpdesk', roles=ARRAY['helpdesk'] WHERE org_id=$1 AND user_id=$2`, f.orgA, f.memberA.ID); err != nil {
		t.Fatal(err)
	}
	for _, otherRole := range []string{"admin", "network-admin", "agents-admin", "auditor", "ai-admin"} {
		if _, err := f.pool.Exec(f.ctx, `UPDATE memberships SET role=$3, roles=ARRAY[$3] WHERE org_id=$1 AND user_id=$2`, f.orgB, f.multi.ID, otherRole); err != nil {
			t.Fatal(err)
		}
		_, err := f.server.AdminResetMfa(f.as(t, f.memberA), api.AdminResetMfaRequestObject{OrgId: f.orgA, UserId: f.multi.ID, Body: body})
		if mfaHandlerErrorCode(err) != "forbidden" {
			t.Fatalf("helpdesk of A resetting a %s of B: %v", otherRole, err)
		}
	}

	// A role in the other organization that is not admin-grade does not protect the person.
	for _, otherRole := range []string{"member", "helpdesk", "ai-view"} {
		if _, err := f.pool.Exec(f.ctx, `UPDATE memberships SET role=$3, roles=ARRAY[$3] WHERE org_id=$1 AND user_id=$2`, f.orgB, f.multi.ID, otherRole); err != nil {
			t.Fatal(err)
		}
		if _, err := f.server.AdminResetMfa(f.as(t, f.adminA), api.AdminResetMfaRequestObject{OrgId: f.orgA, UserId: f.multi.ID, Body: body}); err != nil {
			t.Fatalf("admin of A resetting a %s of B: %v", otherRole, err)
		}
	}

	// A revoked admin-grade membership elsewhere no longer protects.
	if _, err := f.pool.Exec(f.ctx, `UPDATE memberships SET role='owner', roles=ARRAY['owner'], access_revoked_at=now() WHERE org_id=$1 AND user_id=$2`, f.orgB, f.multi.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.server.AdminResetMfa(f.as(t, f.adminA), api.AdminResetMfaRequestObject{OrgId: f.orgA, UserId: f.multi.ID, Body: body}); err != nil {
		t.Fatalf("admin of A resetting someone whose access to B was revoked: %v", err)
	}

	// A deployment administrator who is an owner of A may reset a person who owns B.
	if _, err := f.pool.Exec(f.ctx, `UPDATE memberships SET access_revoked_at=NULL WHERE org_id=$1 AND user_id=$2`, f.orgB, f.multi.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Exec(f.ctx, `UPDATE users SET cp_admin=true WHERE id=$1`, f.ownerA.ID); err != nil {
		t.Fatal(err)
	}
	ownerA, err := f.q.GetUserByID(f.ctx, f.ownerA.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.server.AdminResetMfa(f.as(t, ownerA), api.AdminResetMfaRequestObject{OrgId: f.orgA, UserId: f.multi.ID, Body: body}); err != nil {
		t.Fatalf("deployment administrator resetting the owner of B: %v", err)
	}
}

// RBAC-2 D2: inviting (or re-sending an invitation for) an admin-grade role needs the same step-up as a
// role change; an ordinary invitation stays one step.
func TestRBAC2AdminGradeInvitationRequiresStepUp(t *testing.T) {
	f := newRBAC0Fixture(t, true) // mail fails, so a created invitation answers with its token
	pw, wrong := rbac0Password, "not-the-password"
	invite := func(actor sqlc.User, email, role string, password *string) error {
		_, err := f.server.CreateInvitation(f.as(t, actor), api.CreateInvitationRequestObject{OrgId: f.orgA,
			Body: &api.CreateInvitationJSONRequestBody{Email: openapi_types.Email(email), Role: api.InviteRequestRole(role), CurrentPassword: password}})
		return err
	}
	pending := func(email string) int {
		var n int
		if err := f.pool.QueryRow(f.ctx, `SELECT count(*) FROM invitations WHERE org_id=$1 AND email=$2 AND accepted_at IS NULL AND revoked_at IS NULL`, f.orgA, email).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	for _, role := range []string{"owner", "admin", "network-admin", "agents-admin", "auditor", "ai-admin"} {
		email := "new-" + role + "@rbac2.test"
		if err := invite(f.ownerA, email, role, nil); mfaHandlerErrorCode(err) != "current_password_required" {
			t.Fatalf("inviting %s without step-up: %v", role, err)
		}
		// One wrong password only: the people-management step-up has a failure budget.
		if role == "owner" {
			if err := invite(f.ownerA, email, role, &wrong); mfaHandlerErrorCode(err) != "invalid_credentials" {
				t.Fatalf("inviting %s with a wrong password: %v", role, err)
			}
		}
		if pending(email) != 0 {
			t.Fatalf("an invitation for %s exists without step-up", role)
		}
		if err := invite(f.ownerA, email, role, &pw); err != nil || pending(email) != 1 {
			t.Fatalf("inviting %s with step-up: %v pending=%d", role, err, pending(email))
		}
	}
	// Not admin-grade: no step-up, as before.
	for _, role := range []string{"member", "helpdesk", "ai-view"} {
		email := "new-" + role + "@rbac2.test"
		if err := invite(f.adminA, email, role, nil); err != nil || pending(email) != 1 {
			t.Fatalf("inviting %s: %v pending=%d", role, err, pending(email))
		}
	}
	// A refusal that does not depend on who is asking comes before the password prompt.
	if err := invite(f.adminA, "new-owner-by-admin@rbac2.test", "owner", nil); mfaHandlerErrorCode(err) != "forbidden" {
		t.Fatalf("admin inviting an owner: %v", err)
	}
	if err := invite(f.ownerA, f.memberA.Email, "admin", nil); mfaHandlerErrorCode(err) == "current_password_required" {
		t.Fatalf("an existing member was asked for step-up before being refused: %v", err)
	}

	resend := func(email string, password *string) error {
		_, err := f.server.ResendInvitation(f.as(t, f.ownerA), api.ResendInvitationRequestObject{OrgId: f.orgA,
			Body: &api.ResendInvitationJSONRequestBody{Email: openapi_types.Email(email), CurrentPassword: password}})
		return err
	}
	if err := resend("new-admin@rbac2.test", nil); mfaHandlerErrorCode(err) != "current_password_required" {
		t.Fatalf("re-sending an admin invitation without step-up: %v", err)
	}
	if err := resend("new-admin@rbac2.test", &pw); err != nil {
		t.Fatalf("re-sending an admin invitation with step-up: %v", err)
	}
	if err := resend("new-member@rbac2.test", nil); err != nil {
		t.Fatalf("re-sending a member invitation: %v", err)
	}
}
