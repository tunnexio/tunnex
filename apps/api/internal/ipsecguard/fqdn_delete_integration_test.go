package ipsecguard_test

// FQDN-UX-1 D5: a gateway or site that once resolved FQDN DNS can be
// decommissioned once nothing live uses it; while hostnames still use it the
// delete is refused with their names. Never raw SQL, never a 500.

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/tunnexio/tunnex/apps/api/internal/apierr"
	"github.com/tunnexio/tunnex/apps/api/internal/fqdnresources"
	"github.com/tunnexio/tunnex/apps/api/internal/nodes"
	"github.com/tunnexio/tunnex/apps/api/internal/sites"
	"github.com/tunnexio/tunnex/apps/api/internal/testpostgres"
)

func plainConflict(t *testing.T, err error, code string, mentions ...string) {
	t.Helper()
	var e *apierr.Error
	if !errors.As(err, &e) || e.Code != code {
		t.Fatalf("want %s, got %T %v", code, err, err)
	}
	for _, want := range mentions {
		if !strings.Contains(e.Message, want) {
			t.Fatalf("%s must name %q: %q", code, want, e.Message)
		}
	}
	for _, leak := range []string{"SQLSTATE", "constraint", "violates", "fkey", "FQDN_IN_USE", "ERROR:"} {
		if strings.Contains(e.Message, leak) {
			t.Fatalf("message leaks database text %q: %q", leak, e.Message)
		}
	}
}

func TestFQDNGatewayAndSiteDecommission(t *testing.T) {
	ctx, pool := testpostgres.New(t)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	org, site, gateway, actor := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	exec(`INSERT INTO organizations(id,name,slug,pool_cidr,fqdn_resources_enabled) VALUES($1,'d5',$2,'10.247.0.0/24',true)`, org, "d5-"+org.String()[:8])
	exec(`INSERT INTO users(id,email) VALUES($1,$2)`, actor, actor.String()+"@d5.test")
	exec(`INSERT INTO sites(id,org_id,name) VALUES($1,$2,'Office')`, site, org)
	exec(`INSERT INTO nodes(id,org_id,name,cert_serial,site_id) VALUES($1,$2,'Gateway one',$3,$4)`, gateway, org, "d5-"+gateway.String(), site)
	fqdn := fqdnresources.New(pool)
	config, err := fqdn.SetResolverProfiles(ctx, org, site, gateway, uuid.Nil, "d5-test", "", []fqdnresources.ResolverProfile{{Name: "Corp DNS", ProviderHint: "on_premises", ZoneSuffixes: []string{"corp.test"}, Endpoints: []fqdnresources.ResolverEndpoint{{Address: "10.53.0.53", Port: 53, Transport: "udp"}}}})
	if err != nil {
		t.Fatal(err)
	}
	low, high := 443, 443
	r, err := fqdn.Create(ctx, org, fqdnresources.Input{Name: "Orders", FQDN: "orders.corp.test", Protocol: "tcp", PortLow: &low, PortHigh: &high, Context: &fqdnresources.Context{SiteID: site, GatewayID: gateway}}, uuid.Nil, "d5-test", "")
	if err != nil {
		t.Fatal(err)
	}
	gen := uuid.New()
	exec(`INSERT INTO fqdn_resource_answer_generations(id,org_id,resource_id,generation,resolver_node_id,resolver_site_id,resolver_config_id,resolver_profile_id,resolver_match_suffix,state,effective_ttl,resolved_at) VALUES($1,$2,$3,1,$4,$5,$6,$7,'corp.test','pending','5 minutes',$8)`, gen, org, r.ID, gateway, site, config.ID, config.Profiles[0].ID, time.Now().Add(-time.Second))
	exec(`INSERT INTO fqdn_resource_generation_answers(generation_id,org_id,address) VALUES($1,$2,'10.20.0.10')`, gen, org)
	exec(`UPDATE fqdn_resource_answer_generations SET state='active',activated_at=resolved_at,last_good_at=resolved_at WHERE id=$1`, gen)
	request := uuid.New()
	exec(`INSERT INTO fqdn_gateway_dns_requests(request_id,protocol_version,org_id,resource_id,site_id,gateway_id,hostname,record_types,deadline) VALUES($1,1,$2,$3,$4,$5,'orders.corp.test','["A"]',now()+interval '1 minute')`, request, org, r.ID, site, gateway)

	nodeSvc := nodes.NewService(pool, nil, nil)
	siteSvc := sites.NewService(pool)

	// In use: refused with the hostname named.
	exec(`UPDATE nodes SET revoked_at=now() WHERE id=$1`, gateway)
	plainConflict(t, nodeSvc.DeleteRevokedNode(ctx, actor, org, gateway), "fqdn_resources_use_gateway", "orders.corp.test")
	plainConflict(t, siteSvc.DeleteSite(ctx, actor, org, site), "fqdn_resources_use_site", "orders.corp.test")
	plainConflict(t, siteSvc.UnbindNode(ctx, actor, org, gateway), "fqdn_resources_use_gateway")

	// Archive the hostname; nothing live uses the gateway any more.
	if _, err := fqdn.Delete(ctx, org, r.ID, uuid.Nil, "d5-test", ""); err != nil {
		t.Fatal(err)
	}
	if err := nodeSvc.DeleteRevokedNode(ctx, actor, org, gateway); err != nil {
		t.Fatalf("a gateway with only FQDN history must be deletable: %v", err)
	}
	var history int
	var historyNode uuid.UUID
	if err := pool.QueryRow(ctx, `SELECT count(*), min(resolver_node_id::text)::uuid FROM fqdn_resource_answer_generations WHERE resource_id=$1`, r.ID).Scan(&history, &historyNode); err != nil || history != 1 || historyNode != gateway {
		t.Fatalf("generation history must be kept, detached: count=%d node=%s err=%v", history, historyNode, err)
	}
	var configState, requestState string
	if err := pool.QueryRow(ctx, `SELECT state FROM fqdn_resolver_context_configs WHERE id=$1`, config.ID).Scan(&configState); err != nil || configState != "retired" {
		t.Fatalf("the gateway's resolver config must be retired: %s %v", configState, err)
	}
	if err := pool.QueryRow(ctx, `SELECT state FROM fqdn_gateway_dns_requests WHERE request_id=$1`, request).Scan(&requestState); err != nil || requestState == "pending" {
		t.Fatalf("a pending DNS request must not outlive its gateway: %s %v", requestState, err)
	}
	if err := siteSvc.DeleteSite(ctx, actor, org, site); err != nil {
		t.Fatalf("a site with only FQDN history must be deletable: %v", err)
	}
	if got, err := fqdn.Get(ctx, org, r.ID); err != nil || got.State != "archived" {
		t.Fatalf("archived resource must stay readable: %+v %v", got, err)
	}
}
