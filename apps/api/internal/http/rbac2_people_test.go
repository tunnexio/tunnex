package http

import (
	"testing"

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
