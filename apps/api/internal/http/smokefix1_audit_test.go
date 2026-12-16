package http

import (
	"testing"

	"github.com/google/uuid"

	"github.com/tunnexio/tunnex/apps/api/internal/api"
)

// SMOKE-FIX-1 F5: access rules, network ranges and AI policy targets are named on the audit page; a
// personal Vault credential's title stays private.
func TestSmokeFix1AuditTargetsAreNamed(t *testing.T) {
	f := newRBAC0Fixture(t, false)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := f.pool.Exec(f.ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	group, resource, rule, site, subnet, vault := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	exec(`INSERT INTO user_groups(id,org_id,name) VALUES($1,$2,'Finance')`, group, f.orgA)
	exec(`INSERT INTO resources(id,org_id,name,cidr,protocol,port_low,port_high) VALUES($1,$2,'Finance app','10.20.0.20/32','tcp',80,80)`, resource, f.orgA)
	exec(`INSERT INTO policy_rules(id,org_id,src_kind,src_group_id,dst_kind,dst_resource_id) VALUES($1,$2,'group',$3,'resource',$4)`, rule, f.orgA, group, resource)
	exec(`INSERT INTO sites(id,org_id,name) VALUES($1,$2,'Network A')`, site, f.orgA)
	exec(`INSERT INTO site_subnets(id,site_id,cidr) VALUES($1,$2,'10.20.0.0/24')`, subnet, site)
	exec(`INSERT INTO vault_entries(id,org_id,title,kind,visibility,owner_user_id,current_version,service_name) VALUES($1,$2,'my bank','password','personal',$3,1,'bank')`, vault, f.orgA, f.ownerA.ID)
	write := func(action, kind, target string) {
		exec(`INSERT INTO audit_logs(org_id, actor_user_id, action, target_type, target_id) VALUES($1,$2,$3,$4,$5)`, f.orgA, f.ownerA.ID, action, kind, target)
	}
	write("t.rule", "policy_rule", rule.String())
	write("t.subnet", "site_subnet", subnet.String())
	write("t.ai_group", "ai_policy", group.String())
	write("t.ai_org", "ai_policy", f.orgA.String())
	write("t.vault_personal", "vault_entry", vault.String())
	write("t.rule_gone", "policy_rule", uuid.NewString())

	resp, err := f.server.ListAuditLogs(f.as(t, f.ownerA), api.ListAuditLogsRequestObject{OrgId: f.orgA})
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]*string{}
	for _, e := range resp.(api.ListAuditLogs200JSONResponse).Body {
		names[e.Action] = e.TargetName
	}
	for action, want := range map[string]string{"t.rule": "Finance → Finance app", "t.subnet": "10.20.0.0/24 · Network A", "t.ai_group": "Finance"} {
		if names[action] == nil || *names[action] != want {
			t.Fatalf("%s: %v, want %q", action, names[action], want)
		}
	}
	if names["t.ai_org"] == nil {
		t.Fatal("cost settings target (the organization) not named")
	}
	for _, action := range []string{"t.vault_personal", "t.rule_gone"} {
		if names[action] != nil {
			t.Fatalf("%s named %q", action, *names[action])
		}
	}
}
