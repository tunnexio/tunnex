package http

import (
	"testing"

	"github.com/google/uuid"

	"github.com/tunnexio/tunnex/apps/api/internal/api"
	"github.com/tunnexio/tunnex/apps/api/internal/rbac"
)

// OBS-UX-1 D6: an audit page names its targets, and only the targets of the organization being read.
func TestOBSUX1AuditTargetsAreNamed(t *testing.T) {
	f := newRBAC0Fixture(t, false)
	group := func(org uuid.UUID, name string) uuid.UUID {
		t.Helper()
		var id uuid.UUID
		if err := f.pool.QueryRow(f.ctx, `INSERT INTO user_groups(org_id, name) VALUES($1,$2) RETURNING id`, org, name).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	mine, theirs := group(f.orgA, "billing-team"), group(f.orgB, "other-tenant-team")
	write := func(action, kind, target string) {
		t.Helper()
		if _, err := f.pool.Exec(f.ctx, `INSERT INTO audit_logs(org_id, actor_user_id, action, target_type, target_id) VALUES($1,$2,$3,$4,$5)`,
			f.orgA, f.ownerA.ID, action, kind, target); err != nil {
			t.Fatal(err)
		}
	}
	write("t.group", "group", mine.String())
	write("t.other_org_group", "group", theirs.String())
	write("t.member", "user", f.memberA.ID.String())
	write("t.membership", "membership", f.memberA.ID.String())
	write("t.outsider_membership", "membership", f.outsider.ID.String())
	write("t.outsider", "user", f.outsider.ID.String())
	write("t.gone", "group", uuid.NewString())
	write("t.not_an_id", "group", "not-a-uuid")
	write("t.vault", "vault_entry", mine.String())
	write("t.org", "organization", f.orgA.String())
	write("t.other_org", "organization", f.orgB.String())

	resp, err := f.server.ListAuditLogs(f.as(t, f.ownerA), api.ListAuditLogsRequestObject{OrgId: f.orgA})
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]*string{}
	for _, e := range resp.(api.ListAuditLogs200JSONResponse).Body {
		names[e.Action] = e.TargetName
	}
	want := map[string]string{"t.group": "billing-team", "t.member": f.memberA.Name, "t.membership": f.memberA.Name}
	for action, name := range want {
		if names[action] == nil || *names[action] != name {
			t.Fatalf("%s: target name %v, want %q", action, names[action], name)
		}
	}
	if names["t.org"] == nil || *names["t.org"] == "" {
		t.Fatal("the organization itself is not named")
	}
	for _, action := range []string{"t.other_org_group", "t.outsider", "t.outsider_membership", "t.gone", "t.not_an_id", "t.vault", "t.other_org"} {
		if got, listed := names[action]; !listed {
			t.Fatalf("%s is missing from the page", action)
		} else if got != nil {
			t.Fatalf("%s was named %q", action, *got)
		}
	}

	// The deployment feed names people and organizations.
	operator := f.cpAdmin(t, f.ownerA)
	if _, err = f.pool.Exec(f.ctx, `INSERT INTO audit_logs(actor_user_id, action, target_type, target_id) VALUES($1,'t.deployment_user','user',$2),($1,'t.deployment_group','group',$3)`,
		operator.ID, f.outsider.ID.String(), mine.String()); err != nil {
		t.Fatal(err)
	}
	dresp, err := f.server.ListDeploymentAuditLogs(f.as(t, operator), api.ListDeploymentAuditLogsRequestObject{})
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range dresp.(api.ListDeploymentAuditLogs200JSONResponse).Body {
		switch e.Action {
		case "t.deployment_user":
			if e.TargetName == nil || *e.TargetName != f.outsider.Email {
				t.Fatalf("deployment feed person: %v", e.TargetName)
			}
		case "t.deployment_group":
			if e.TargetName != nil {
				t.Fatalf("the deployment feed named an organization's group: %q", *e.TargetName)
			}
		}
	}
}

// OBS-UX-1 D10: network admin reads Alerts and changes nothing there.
func TestOBSUX1NetworkAdminReadsAlerts(t *testing.T) {
	if !rbac.Can(rbac.RoleNetworkAdmin, rbac.PermAlertingView) {
		t.Fatal("network admin cannot read alerts")
	}
	if rbac.Can(rbac.RoleNetworkAdmin, rbac.PermAlertingManage) {
		t.Fatal("network admin can manage alert delivery")
	}
	for _, role := range []string{rbac.RoleMember, rbac.RoleHelpdesk} {
		if rbac.Can(role, rbac.PermAlertingView) {
			t.Fatalf("%s reads alerts", role)
		}
	}
}
