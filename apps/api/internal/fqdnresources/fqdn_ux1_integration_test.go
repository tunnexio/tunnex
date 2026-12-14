package fqdnresources

// FQDN-UX-1 proofs (docs/FQDN-UX-1-decisions.md). Each test owns a disposable
// database at the newest migration.

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tunnexio/tunnex/apps/api/internal/apierr"
	"github.com/tunnexio/tunnex/apps/api/internal/fqdnresolver"
	"github.com/tunnexio/tunnex/apps/api/internal/testpostgres"
)

type ux1Fixture struct {
	t                     *testing.T
	ctx                   context.Context
	pool                  *pgxpool.Pool
	svc                   *Service
	org, site, gateway    uuid.UUID
	config, profile       uuid.UUID
	generationSequenceFor map[uuid.UUID]int64
}

func newUX1Fixture(t *testing.T, enabled bool) *ux1Fixture {
	t.Helper()
	ctx, pool := testpostgres.New(t)
	f := &ux1Fixture{t: t, ctx: ctx, pool: pool, svc: New(pool), org: uuid.New(), site: uuid.New(), gateway: uuid.New(), generationSequenceFor: map[uuid.UUID]int64{}}
	f.exec(`INSERT INTO organizations(id,name,slug,pool_cidr,fqdn_resources_enabled) VALUES($1,'ux1',$2,'10.248.0.0/24',$3)`, f.org, "ux1-"+f.org.String()[:8], enabled)
	f.exec(`INSERT INTO sites(id,org_id,name) VALUES($1,$2,'Office')`, f.site, f.org)
	// F4: the answers these fixtures publish (10.20.x) are inside an approved range.
	f.exec(`INSERT INTO site_subnets(id,site_id,cidr,status) VALUES($1,$2,'10.20.0.0/16','approved')`, uuid.New(), f.site)
	f.exec(`INSERT INTO nodes(id,org_id,name,cert_serial,site_id) VALUES($1,$2,'Gateway one',$3,$4)`, f.gateway, f.org, "ux1-"+f.gateway.String(), f.site)
	config, err := f.svc.SetResolverProfiles(ctx, f.org, f.site, f.gateway, uuid.Nil, "ux1-test", "", []ResolverProfile{{Name: "Corp DNS", ProviderHint: "on_premises", ZoneSuffixes: []string{"corp.test"}, Endpoints: []ResolverEndpoint{{Address: "10.53.0.53", Port: 53, Transport: "udp"}}}})
	if err != nil {
		t.Fatal(err)
	}
	f.config, f.profile = config.ID, config.Profiles[0].ID
	return f
}

func (f *ux1Fixture) exec(q string, args ...any) {
	f.t.Helper()
	if _, err := f.pool.Exec(f.ctx, q, args...); err != nil {
		f.t.Fatal(err)
	}
}

func (f *ux1Fixture) resource(name, host string) Resource {
	f.t.Helper()
	r, err := f.svc.Create(f.ctx, f.org, Input{Name: name, FQDN: host, Protocol: "tcp", PortLow: intPtr(443), PortHigh: intPtr(443), Context: &Context{SiteID: f.site, GatewayID: f.gateway}}, uuid.Nil, "ux1-test", "")
	if err != nil {
		f.t.Fatal(err)
	}
	return r
}

// publish writes an active generation the way the resolver store does.
func (f *ux1Fixture) publish(resource uuid.UUID, resolvedAt time.Time, ttl string, addresses ...string) uuid.UUID {
	f.t.Helper()
	f.generationSequenceFor[resource]++
	id := uuid.New()
	f.exec(`UPDATE fqdn_resource_answer_generations SET state='retired',ended_at=$3 WHERE org_id=$1 AND resource_id=$2 AND state='active'`, f.org, resource, resolvedAt)
	f.exec(`INSERT INTO fqdn_resource_answer_generations(id,org_id,resource_id,generation,resolver_node_id,resolver_site_id,resolver_config_id,resolver_profile_id,resolver_match_suffix,state,effective_ttl,resolved_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,'corp.test','pending',$9::interval,$10)`, id, f.org, resource, f.generationSequenceFor[resource], f.gateway, f.site, f.config, f.profile, ttl, resolvedAt)
	for _, a := range addresses {
		f.exec(`INSERT INTO fqdn_resource_generation_answers(generation_id,org_id,address) VALUES($1,$2,$3::inet)`, id, f.org, a)
	}
	f.exec(`UPDATE fqdn_resource_answer_generations SET state='active',activated_at=resolved_at,last_good_at=resolved_at WHERE id=$1`, id)
	return id
}

func (f *ux1Fixture) withdrawn(resource uuid.UUID, code string, dropped ...string) {
	f.t.Helper()
	f.generationSequenceFor[resource]++
	if dropped == nil {
		dropped = []string{}
	}
	f.exec(`INSERT INTO fqdn_resource_answer_generations(org_id,resource_id,generation,resolver_node_id,resolver_site_id,resolver_config_id,resolver_profile_id,resolver_match_suffix,state,effective_ttl,resolved_at,ended_at,failure_code,dropped_addresses) VALUES($1,$2,$3,$4,$5,$6,$7,'corp.test','withdrawn','30 seconds',now(),now(),$8,$9::inet[])`, f.org, resource, f.generationSequenceFor[resource], f.gateway, f.site, f.config, f.profile, code, dropped)
}

func (f *ux1Fixture) groupRule(resource uuid.UUID, group string) uuid.UUID {
	f.t.Helper()
	g, rule := uuid.New(), uuid.New()
	f.exec(`INSERT INTO user_groups(id,org_id,name) VALUES($1,$2,$3)`, g, f.org, group)
	f.exec(`INSERT INTO policy_rules(id,org_id,src_kind,src_group_id,dst_kind,dst_fqdn_resource_id) VALUES($1,$2,'group',$3,'fqdn_resource',$4)`, rule, f.org, g, resource)
	return rule
}

func (f *ux1Fixture) snapshotIDs() map[uuid.UUID]bool {
	f.t.Helper()
	gens, err := fqdnresolver.ActiveGenerationsWithQuery(f.ctx, f.pool, f.org)
	if err != nil {
		f.t.Fatal(err)
	}
	out := map[uuid.UUID]bool{}
	for _, g := range gens {
		out[g.ResourceID] = true
	}
	return out
}

func apiCode(err error) string {
	var e *apierr.Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

func noSQLText(t *testing.T, err error) {
	t.Helper()
	var e *apierr.Error
	if !errors.As(err, &e) {
		t.Fatalf("expected a plain API error, got %T %v", err, err)
	}
	for _, leak := range []string{"SQLSTATE", "constraint", "violates", "duplicate key", "fqdn_resources", "fkey", "pq:", "ERROR:"} {
		if strings.Contains(e.Message, leak) {
			t.Fatalf("API message leaks database text %q: %q", leak, e.Message)
		}
	}
}

// D3 (F1): archive instead of delete.
func TestUX1ArchiveKeepsHistoryAndFreesHostname(t *testing.T) {
	f := newUX1Fixture(t, true)
	r := f.resource("Orders", "orders.corp.test")
	f.publish(r.ID, time.Now().Add(-time.Second), "5 minutes", "10.20.0.10")
	rule := f.groupRule(r.ID, "Engineering")

	_, err := f.svc.Delete(f.ctx, f.org, r.ID, uuid.Nil, "ux1-test", "")
	if apiCode(err) != "fqdn_resource_in_use" || !strings.Contains(err.Error(), "Engineering") {
		t.Fatalf("a resource used by a rule must be refused with the rule named: %v", err)
	}
	if d, err := f.svc.Detail(f.ctx, f.org, r.ID); err != nil || len(d.ReferencingRules) != 1 || d.ReferencingRules[0].SourceName != "Engineering" {
		t.Fatalf("detail must name the rule source: %+v err=%v", d.ReferencingRules, err)
	}
	f.exec(`DELETE FROM policy_rules WHERE id=$1`, rule)

	if !r.HasHistory {
		if got, _ := f.svc.Get(f.ctx, f.org, r.ID); !got.HasHistory {
			t.Fatal("a resolved resource must report has_history")
		}
	}
	if archived, err := f.svc.Delete(f.ctx, f.org, r.ID, uuid.Nil, "ux1-test", ""); err != nil || !archived {
		t.Fatalf("a resource with history must archive: archived=%v err=%v", archived, err)
	}
	got, err := f.svc.Get(f.ctx, f.org, r.ID)
	if err != nil || got.State != "archived" || got.ArchivedAt == nil || got.Context != nil {
		t.Fatalf("archived resource projection=%+v err=%v", got, err)
	}
	list, err := f.svc.List(f.ctx, f.org)
	if err != nil || len(list) != 0 {
		t.Fatalf("archived resource must leave the list: %+v err=%v", list, err)
	}
	var history, active int
	if err := f.pool.QueryRow(f.ctx, `SELECT count(*), count(*) FILTER (WHERE state='active') FROM fqdn_resource_answer_generations WHERE resource_id=$1`, r.ID).Scan(&history, &active); err != nil || history != 1 || active != 0 {
		t.Fatalf("history must stay and nothing stay active: history=%d active=%d err=%v", history, active, err)
	}
	if f.snapshotIDs()[r.ID] {
		t.Fatal("an archived resource still compiles")
	}
	due, err := fqdnresolver.NewPostgresStore(f.pool).Due(f.ctx, time.Now().Add(time.Hour), 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range due {
		if w.ResourceID == r.ID {
			t.Fatal("an archived resource is still scheduled to resolve")
		}
	}
	if _, err := f.svc.Update(f.ctx, f.org, r.ID, Input{Name: "Orders again", FQDN: "orders.corp.test", Protocol: "any"}, uuid.Nil, "ux1-test", ""); apiCode(err) != "fqdn_resource_archived" {
		t.Fatalf("an archived resource must not be edited: %v", err)
	}
	if _, err := f.pool.Exec(f.ctx, `INSERT INTO policy_rules(org_id,src_kind,src_cidr,dst_kind,dst_fqdn_resource_id) VALUES($1,'cidr','10.0.0.0/24','fqdn_resource',$2)`, f.org, r.ID); err == nil {
		t.Fatal("a rule could name an archived resource")
	}
	again := f.resource("Orders", "orders.corp.test")
	if again.ID == r.ID || again.State == "archived" {
		t.Fatalf("hostname and name must be free after archive: %+v", again)
	}
	var auditCount int
	if err := f.pool.QueryRow(f.ctx, `SELECT count(*) FROM audit_logs WHERE target_id=$1 AND action='fqdn_resource.archived'`, r.ID.String()).Scan(&auditCount); err != nil || auditCount != 1 {
		t.Fatalf("archive must be audited: %d %v", auditCount, err)
	}

	// No history at all: a real delete is still the right thing.
	draft, err := f.svc.Create(f.ctx, f.org, Input{Name: "Draft", FQDN: "draft.corp.test", Protocol: "any"}, uuid.Nil, "ux1-test", "")
	if err != nil {
		t.Fatal(err)
	}
	if draft.HasHistory {
		t.Fatal("a new resource has no history")
	}
	if archived, err := f.svc.Delete(f.ctx, f.org, draft.ID, uuid.Nil, "ux1-test", ""); err != nil || archived {
		t.Fatalf("no-history delete: archived=%v err=%v", archived, err)
	}
	if _, err := f.svc.Get(f.ctx, f.org, draft.ID); apiCode(err) != "fqdn_resource_not_found" {
		t.Fatalf("a resource with no history must be deleted: %v", err)
	}

	// Gateway DNS requests are history too: they used to leak a raw FK error.
	asked := f.resource("Asked", "asked.corp.test")
	f.exec(`INSERT INTO fqdn_gateway_dns_requests(request_id,protocol_version,org_id,resource_id,site_id,gateway_id,hostname,record_types,deadline,state,expired_at) VALUES($1,1,$2,$3,$4,$5,'asked.corp.test','["A"]',now(),'expired',now())`, uuid.New(), f.org, asked.ID, f.site, f.gateway)
	if _, err := f.svc.Delete(f.ctx, f.org, asked.ID, uuid.Nil, "ux1-test", ""); err != nil {
		t.Fatalf("a resource with gateway DNS requests must archive: %v", err)
	}
}

// D4: editing hostname, ports or gateway after the first resolve.
func TestUX1EditAfterResolveWithdrawsAndStartsOver(t *testing.T) {
	f := newUX1Fixture(t, true)
	r := f.resource("Orders", "orders.corp.test")
	old := f.publish(r.ID, time.Now().Add(-time.Second), "5 minutes", "10.20.0.10")
	f.groupRule(r.ID, "Engineering")
	if !f.snapshotIDs()[r.ID] {
		t.Fatal("fixture generation must compile before the edit")
	}
	in := Input{Name: "Orders", FQDN: "billing.corp.test", Protocol: "tcp", PortLow: intPtr(443), PortHigh: intPtr(443), Context: &Context{SiteID: f.site, GatewayID: f.gateway}}
	preview, err := f.svc.Preview(f.ctx, f.org, r.ID, in)
	if err != nil || !preview.MutationAllowed || preview.ExpectedImpactToken == nil || preview.ReferencingRuleCount != 1 || !preview.GenerationWithdrawalRequired || preview.RefusalReason != nil {
		t.Fatalf("preview must allow the edit and list its impact: %+v err=%v", preview, err)
	}
	if _, err := f.svc.Update(f.ctx, f.org, r.ID, in, uuid.Nil, "ux1-test", ""); apiCode(err) != "fqdn_resource_stale_preview" {
		t.Fatalf("the impact preview stays required: %v", err)
	}
	in.ExpectedImpactToken = preview.ExpectedImpactToken
	updated, err := f.svc.Update(f.ctx, f.org, r.ID, in, uuid.Nil, "ux1-test", "")
	if err != nil || updated.FQDN != "billing.corp.test" || updated.State != "resolving" {
		t.Fatalf("edit must save and wait for a new resolve: %+v err=%v", updated, err)
	}
	var state, code string
	if err := f.pool.QueryRow(f.ctx, `SELECT state, COALESCE(failure_code,'') FROM fqdn_resource_answer_generations WHERE id=$1`, old).Scan(&state, &code); err != nil || state != "withdrawn" || code != "resource_edited" {
		t.Fatalf("old generation must be withdrawn: %s %s %v", state, code, err)
	}
	if f.snapshotIDs()[r.ID] {
		t.Fatal("old answers still compile under the new hostname")
	}
	// Port-only change follows the same rule.
	f.publish(r.ID, time.Now().Add(-time.Second), "5 minutes", "10.20.0.11")
	in.PortLow, in.PortHigh, in.ExpectedImpactToken = intPtr(8443), intPtr(8443), nil
	preview, err = f.svc.Preview(f.ctx, f.org, r.ID, in)
	if err != nil || !preview.MutationAllowed {
		t.Fatalf("port edit preview: %+v %v", preview, err)
	}
	in.ExpectedImpactToken = preview.ExpectedImpactToken
	if _, err := f.svc.Update(f.ctx, f.org, r.ID, in, uuid.Nil, "ux1-test", ""); err != nil {
		t.Fatal(err)
	}
	if f.snapshotIDs()[r.ID] {
		t.Fatal("old answers still compile under the new ports")
	}
	// A rename alone keeps the generation.
	gen := f.publish(r.ID, time.Now().Add(-time.Second), "5 minutes", "10.20.0.12")
	in.Name, in.ExpectedImpactToken = "Billing", nil
	if _, err := f.svc.Update(f.ctx, f.org, r.ID, in, uuid.Nil, "ux1-test", ""); err != nil {
		t.Fatal(err)
	}
	if err := f.pool.QueryRow(f.ctx, `SELECT state FROM fqdn_resource_answer_generations WHERE id=$1`, gen).Scan(&state); err != nil || state != "active" {
		t.Fatalf("a rename must not withdraw: %s %v", state, err)
	}
}

// D5: deleting a gateway or site that served FQDN DNS never leaks SQL.
func TestUX1GatewayAndSiteDeleteConflictsArePlain(t *testing.T) {
	f := newUX1Fixture(t, true)
	r := f.resource("Orders", "orders.corp.test")
	f.publish(r.ID, time.Now().Add(-time.Second), "5 minutes", "10.20.0.10")

	// Reproduce: unbinding (or deleting the site, whose FK sets the gateway's
	// site to NULL) fires the rebind trigger; deleting the revoked gateway or
	// the site hits ON DELETE RESTRICT. Every one was a raw database error.
	_, unbindErr := f.pool.Exec(f.ctx, `UPDATE nodes SET site_id=NULL WHERE id=$1`, f.gateway)
	_, siteErr := f.pool.Exec(f.ctx, `DELETE FROM sites WHERE id=$1`, f.site)
	f.exec(`UPDATE nodes SET revoked_at=now() WHERE id=$1`, f.gateway)
	_, nodeErr := f.pool.Exec(f.ctx, `DELETE FROM nodes WHERE id=$1 AND revoked_at IS NOT NULL`, f.gateway)
	for name, raw := range map[string]error{"unbind": unbindErr, "site": siteErr, "gateway": nodeErr} {
		if raw == nil {
			t.Fatalf("%s: expected the database to refuse", name)
		}
		mapped := DeleteConflict(raw)
		if apiCode(mapped) != "fqdn_resources_use_gateway" && apiCode(mapped) != "fqdn_resources_use_site" {
			t.Fatalf("%s: raw error not mapped: %v -> %v", name, raw, mapped)
		}
		noSQLText(t, mapped)
	}
	f.exec(`UPDATE nodes SET revoked_at=NULL WHERE id=$1`, f.gateway)

	// After archive nothing live uses the gateway: the delete succeeds and the
	// history stays, detached (0263). Full service wiring is proven in
	// ipsecguard/fqdn_delete_integration_test.go.
	if _, err := f.svc.Delete(f.ctx, f.org, r.ID, uuid.Nil, "ux1-test", ""); err != nil {
		t.Fatal(err)
	}
	f.exec(`UPDATE nodes SET revoked_at=now() WHERE id=$1`, f.gateway)
	if _, err := f.pool.Exec(f.ctx, `DELETE FROM nodes WHERE id=$1`, f.gateway); err != nil {
		t.Fatalf("history-only gateway delete: %v", err)
	}
	if _, err := f.pool.Exec(f.ctx, `DELETE FROM sites WHERE id=$1`, f.site); err != nil {
		t.Fatalf("history-only site delete: %v", err)
	}
	// Unrelated errors pass through untouched.
	other := errors.New("unrelated")
	if DeleteConflict(other) != other || DeleteConflict(nil) != nil {
		t.Fatal("unrelated errors must pass through")
	}
}

// D6 and D1: the two new states.
func TestUX1WaitingForFeatureAndOutsideApprovedRanges(t *testing.T) {
	f := newUX1Fixture(t, false)
	r := f.resource("Orders", "orders.corp.test")
	d, err := f.svc.Detail(f.ctx, f.org, r.ID)
	if err != nil || d.Resource.State != "waiting_for_feature" || d.NextAction != "enable_fqdn_access" {
		t.Fatalf("feature off must say so: state=%s next=%s err=%v", d.Resource.State, d.NextAction, err)
	}
	f.publish(r.ID, time.Now().Add(-time.Second), "5 minutes", "10.20.0.10")
	if got, _ := f.svc.Get(f.ctx, f.org, r.ID); got.State != "waiting_for_feature" {
		t.Fatalf("an old generation is not healthy while the feature is off: %s", got.State)
	}
	draft, err := f.svc.Create(f.ctx, f.org, Input{Name: "Draft", FQDN: "draft.corp.test", Protocol: "any"}, uuid.Nil, "ux1-test", "")
	if err != nil || draft.State != "draft" {
		t.Fatalf("draft keeps its own state and next step: %+v %v", draft, err)
	}
	f.exec(`UPDATE organizations SET fqdn_resources_enabled=true WHERE id=$1`, f.org)
	if got, _ := f.svc.Get(f.ctx, f.org, r.ID); got.State != "healthy" {
		t.Fatalf("feature on: %s", got.State)
	}

	f.withdrawn(r.ID, "outside_approved_ranges", "203.0.113.9", "10.248.0.5")
	d, err = f.svc.Detail(f.ctx, f.org, r.ID)
	if err != nil || d.Resource.State != "outside_approved_ranges" || d.NextAction != "review_dns_records" {
		t.Fatalf("outside ranges state: %s next=%s err=%v", d.Resource.State, d.NextAction, err)
	}
	if strings.Join(d.Resource.DroppedAddresses, ",") != "10.248.0.5,203.0.113.9" || len(d.ActiveAnswers) != 0 {
		t.Fatalf("dropped addresses: %v active=%v", d.Resource.DroppedAddresses, d.ActiveAnswers)
	}
	list, _ := f.svc.List(f.ctx, f.org)
	if len(list) != 2 || list[0].State != "outside_approved_ranges" || len(list[0].DroppedAddresses) != 2 {
		t.Fatalf("list carries the state and addresses: %+v", list)
	}
}

// D7: the list's "healthy" is exactly the policy snapshot's eligibility.
func TestUX1ListHealthMatchesPolicySnapshot(t *testing.T) {
	for _, enabled := range []bool{true, false} {
		f := newUX1Fixture(t, enabled)
		fresh := f.resource("Fresh", "fresh.corp.test")
		f.publish(fresh.ID, time.Now().Add(-time.Second), "5 minutes", "10.20.0.1")
		expired := f.resource("Expired", "expired.corp.test")
		f.publish(expired.ID, time.Now().Add(-2*time.Hour), "5 minutes", "10.20.0.2")
		archived := f.resource("Archived", "archived.corp.test")
		f.publish(archived.ID, time.Now().Add(-time.Second), "5 minutes", "10.20.0.3")
		if _, err := f.svc.Delete(f.ctx, f.org, archived.ID, uuid.Nil, "ux1-test", ""); err != nil {
			t.Fatal(err)
		}
		revoked := f.resource("Revoked", "revoked.corp.test")
		f.publish(revoked.ID, time.Now().Add(-time.Second), "5 minutes", "10.20.0.4")

		check := func(stage string) {
			t.Helper()
			snapshot := f.snapshotIDs()
			list, err := f.svc.List(f.ctx, f.org)
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range list {
				want := snapshot[r.ID] && enabled
				if (r.State == "healthy") != want {
					t.Fatalf("%s enabled=%v %s: list state %q, snapshot eligible %v", stage, enabled, r.Name, r.State, snapshot[r.ID])
				}
			}
			for _, id := range []uuid.UUID{fresh.ID, expired.ID, archived.ID, revoked.ID} {
				got, err := f.svc.Get(f.ctx, f.org, id)
				if err != nil {
					t.Fatal(err)
				}
				if (got.State == "healthy") != (snapshot[id] && enabled) {
					t.Fatalf("%s enabled=%v %s: get state %q, snapshot eligible %v", stage, enabled, got.Name, got.State, snapshot[id])
				}
			}
		}
		check("before revoke")
		f.exec(`UPDATE nodes SET revoked_at=now() WHERE id=$1`, f.gateway)
		check("after revoke")
		if enabled {
			if got, _ := f.svc.Get(f.ctx, f.org, expired.ID); got.State != "stale" {
				t.Fatalf("an expired active generation is stale, got %s", got.State)
			}
		}
	}
}

// D8: constraint and trigger errors become plain sentences.
func TestUX1ConstraintErrorsArePlain(t *testing.T) {
	f := newUX1Fixture(t, true)
	f.resource("Orders", "orders.corp.test")
	_, err := f.svc.Create(f.ctx, f.org, Input{Name: "Other", FQDN: "orders.corp.test", Protocol: "any"}, uuid.Nil, "ux1-test", "")
	if apiCode(err) != "fqdn_resource_hostname_in_use" {
		t.Fatalf("duplicate hostname: %v", err)
	}
	noSQLText(t, err)
	_, err = f.svc.Create(f.ctx, f.org, Input{Name: "orders", FQDN: "other.corp.test", Protocol: "any"}, uuid.Nil, "ux1-test", "")
	if apiCode(err) != "fqdn_resource_name_in_use" {
		t.Fatalf("duplicate name: %v", err)
	}
	noSQLText(t, err)
	otherSite := uuid.New()
	f.exec(`INSERT INTO sites(id,org_id,name) VALUES($1,$2,'Other')`, otherSite, f.org)
	_, err = f.svc.Create(f.ctx, f.org, Input{Name: "Wrong", FQDN: "wrong.corp.test", Protocol: "any", Context: &Context{SiteID: otherSite, GatewayID: f.gateway}}, uuid.Nil, "ux1-test", "")
	if apiCode(err) != "fqdn_resolver_gateway_not_in_site" {
		t.Fatalf("gateway not in site: %v", err)
	}
	noSQLText(t, err)
}

// D9: one suffix, one active resolver.
func TestUX1SecondResolverForSuffixRefusedWithBothNames(t *testing.T) {
	f := newUX1Fixture(t, true)
	second := uuid.New()
	f.exec(`INSERT INTO nodes(id,org_id,name,cert_serial,site_id) VALUES($1,$2,'Gateway two',$3,$4)`, second, f.org, "ux1-"+second.String(), f.site)
	profile := func(name string, suffixes ...string) []ResolverProfile {
		return []ResolverProfile{{Name: name, ProviderHint: "on_premises", ZoneSuffixes: suffixes, Endpoints: []ResolverEndpoint{{Address: "10.53.0.54", Port: 53, Transport: "udp"}}}}
	}
	_, err := f.svc.SetResolverProfiles(f.ctx, f.org, f.site, second, uuid.Nil, "ux1-test", "", profile("Branch DNS", "corp.test"))
	if apiCode(err) != "duplicate_resolver_suffix" || !strings.Contains(err.Error(), "Corp DNS") || !strings.Contains(err.Error(), "Branch DNS") {
		t.Fatalf("second resolver for corp.test must be refused with both names: %v", err)
	}
	// HA (D11): a second gateway in front of the same DNS server is allowed,
	// because every device gets the same forward either way.
	same := profile("Branch DNS", "corp.test")
	same[0].Endpoints = []ResolverEndpoint{{Address: "10.53.0.53", Port: 53, Transport: "tcp"}}
	if _, err := f.svc.SetResolverProfiles(f.ctx, f.org, f.site, second, uuid.Nil, "ux1-test", "", same); err != nil {
		t.Fatalf("same suffix, same DNS server on a second gateway must be allowed: %v", err)
	}
	// A DNS-records profile is served by its own gateway's address, so next to
	// a forwarding profile on another gateway a device on it would see two.
	f.exec(`UPDATE nodes SET capabilities='{"max_policy_version":14}',policy_reported_at=clock_timestamp() WHERE id=$1`, second)
	records := []ResolverProfile{{Name: "Records", ProviderHint: "on_premises", ZoneSuffixes: []string{"corp.test"}, StaticRecords: []ResolverStaticRecord{{Name: "app.corp.test", Type: "A", Value: "10.20.0.80", TTL: 300}}}}
	if _, err := f.svc.SetResolverProfiles(f.ctx, f.org, f.site, second, uuid.Nil, "ux1-test", "", records); apiCode(err) != "duplicate_resolver_suffix" || !strings.Contains(err.Error(), "Corp DNS") {
		t.Fatalf("records profile next to a forwarding profile must be refused: %v", err)
	}
	// A different (even nested) suffix is a different zone.
	if _, err := f.svc.SetResolverProfiles(f.ctx, f.org, f.site, second, uuid.Nil, "ux1-test", "", profile("Branch DNS", "branch.corp.test")); err != nil {
		t.Fatalf("a distinct suffix must be accepted: %v", err)
	}
	// Re-saving the owner itself is not a conflict.
	if _, err := f.svc.SetResolverProfiles(f.ctx, f.org, f.site, f.gateway, uuid.Nil, "ux1-test", "", profile("Corp DNS", "corp.test")); err != nil {
		t.Fatalf("re-saving the owning profile: %v", err)
	}
	// Once the owner is removed, another gateway may serve it.
	if err := f.svc.DeleteResolverConfig(f.ctx, f.org, f.site, f.gateway, uuid.Nil, "ux1-test", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.SetResolverProfiles(f.ctx, f.org, f.site, second, uuid.Nil, "ux1-test", "", profile("Branch DNS", "corp.test")); err != nil {
		t.Fatalf("a retired profile must not hold the suffix: %v", err)
	}
	// Within one save, both names are given too.
	_, err = f.svc.SetResolverProfiles(f.ctx, f.org, f.site, f.gateway, uuid.Nil, "ux1-test", "", append(profile("One", "x.test"), profile("Two", "x.test")...))
	if apiCode(err) != "duplicate_resolver_suffix" || !strings.Contains(err.Error(), "One") || !strings.Contains(err.Error(), "Two") {
		t.Fatalf("in-save duplicate must name both: %v", err)
	}
}

// Walk-reconcile: a healthy resource with some answers refused still reports
// the refused ones, so the console can warn about a partial drop.
func TestUX1HealthyResourceKeepsPartiallyDroppedAddresses(t *testing.T) {
	f := newUX1Fixture(t, true)
	r := f.resource("Partial", "partial.corp.test")
	f.generationSequenceFor[r.ID]++
	id := uuid.New()
	resolvedAt := time.Now().Add(-time.Second)
	f.exec(`INSERT INTO fqdn_resource_answer_generations(id,org_id,resource_id,generation,resolver_node_id,resolver_site_id,resolver_config_id,resolver_profile_id,resolver_match_suffix,state,effective_ttl,resolved_at,dropped_addresses) VALUES($1,$2,$3,$4,$5,$6,$7,$8,'corp.test','pending','5 minutes'::interval,$9,ARRAY['203.0.113.7']::inet[])`, id, f.org, r.ID, f.generationSequenceFor[r.ID], f.gateway, f.site, f.config, f.profile, resolvedAt)
	f.exec(`INSERT INTO fqdn_resource_generation_answers(generation_id,org_id,address) VALUES($1,$2,'10.20.0.10'::inet)`, id, f.org)
	f.exec(`UPDATE fqdn_resource_answer_generations SET state='active',activated_at=resolved_at,last_good_at=resolved_at WHERE id=$1`, id)
	got, err := f.svc.Get(f.ctx, f.org, r.ID)
	if err != nil || got.State != "healthy" {
		t.Fatalf("state: %s err=%v", got.State, err)
	}
	if strings.Join(got.DroppedAddresses, ",") != "203.0.113.7" {
		t.Fatalf("partial drop not reported: %v", got.DroppedAddresses)
	}
}

// D19: list and detail apply the resolver's own answer policy against the
// site's CURRENT approved ranges, so withdrawing an approval shows at once.
func TestUX1ListAppliesCurrentApprovedRanges(t *testing.T) {
	f := newUX1Fixture(t, true)
	f.exec(`DELETE FROM site_subnets WHERE site_id=$1`, f.site)
	approved := uuid.New()
	f.exec(`INSERT INTO site_subnets(id,site_id,cidr,status) VALUES($1,$2,'10.20.0.0/24','approved')`, approved, f.site)
	f.exec(`INSERT INTO site_subnets(id,site_id,cidr,status) VALUES($1,$2,'10.30.0.0/24','approved')`, uuid.New(), f.site)
	r := f.resource("Orders", "orders.corp.test")
	f.publish(r.ID, time.Now().Add(-time.Second), "1 hour", "10.20.0.10", "10.30.0.5")
	if got, _ := f.svc.Get(f.ctx, f.org, r.ID); got.State != "healthy" || got.AnswerCount != 2 || len(got.DroppedAddresses) != 0 {
		t.Fatalf("all answers approved: %+v", got)
	}

	// Partly outside: still healthy, the refused address listed, not counted.
	f.exec(`DELETE FROM site_subnets WHERE site_id=$1 AND cidr='10.30.0.0/24'`, f.site)
	got, _ := f.svc.Get(f.ctx, f.org, r.ID)
	if got.State != "healthy" || got.AnswerCount != 1 || strings.Join(got.DroppedAddresses, ",") != "10.30.0.5" {
		t.Fatalf("partly outside: state=%s count=%d dropped=%v", got.State, got.AnswerCount, got.DroppedAddresses)
	}
	d, err := f.svc.Detail(f.ctx, f.org, r.ID)
	if err != nil || strings.Join(d.ActiveAnswers, ",") != "10.20.0.10" {
		t.Fatalf("detail must list only the answers that open access: %v %v", d.ActiveAnswers, err)
	}

	// Approval withdrawn: outside at once, without waiting for the 1 hour TTL.
	f.exec(`UPDATE site_subnets SET status='pending' WHERE id=$1`, approved)
	list, err := f.svc.List(f.ctx, f.org)
	if err != nil || len(list) != 1 || list[0].State != "outside_approved_ranges" || strings.Join(list[0].DroppedAddresses, ",") != "10.20.0.10,10.30.0.5" {
		t.Fatalf("approval withdrawn: %+v err=%v", list, err)
	}
	if d, _ := f.svc.Detail(f.ctx, f.org, r.ID); d.NextAction != "review_dns_records" || len(d.ActiveAnswers) != 0 {
		t.Fatalf("outside detail: next=%s answers=%v", d.NextAction, d.ActiveAnswers)
	}

	// A Tunnex-owned answer poisons its family, exactly as in the resolver.
	f.exec(`UPDATE site_subnets SET status='approved' WHERE id=$1`, approved)
	f.publish(r.ID, time.Now().Add(-time.Second), "1 hour", "10.20.0.10", "10.248.0.5")
	if got, _ := f.svc.Get(f.ctx, f.org, r.ID); got.State != "outside_approved_ranges" {
		t.Fatalf("a device-pool answer must refuse the family: %+v", got)
	}
}

// D17: a generation resolved by another live gateway of the same site
// (failover) authorizes traffic, so the list shows it healthy, and says which
// gateway resolved.
func TestUX1FailoverGenerationIsHealthyAndNamesGateway(t *testing.T) {
	f := newUX1Fixture(t, true)
	r := f.resource("Orders", "orders.corp.test")
	if r.ResolvedByGateway != nil {
		t.Fatalf("no generation yet, no resolving gateway: %+v", r.ResolvedByGateway)
	}
	f.publish(r.ID, time.Now().Add(-time.Second), "5 minutes", "10.20.0.10")
	if got, _ := f.svc.Get(f.ctx, f.org, r.ID); got.ResolvedByGateway == nil || got.ResolvedByGateway.ID != f.gateway || got.ResolvedByGateway.Name != "Gateway one" {
		t.Fatalf("selected gateway resolved: %+v", got.ResolvedByGateway)
	}
	standby := uuid.New()
	f.exec(`INSERT INTO nodes(id,org_id,name,cert_serial,site_id) VALUES($1,$2,'Gateway two',$3,$4)`, standby, f.org, "ux1-"+standby.String(), f.site)
	cfg, err := f.svc.SetResolverProfiles(f.ctx, f.org, f.site, standby, uuid.Nil, "ux1-test", "", []ResolverProfile{{Name: "Corp DNS", ProviderHint: "on_premises", ZoneSuffixes: []string{"corp.test"}, Endpoints: []ResolverEndpoint{{Address: "10.53.0.53", Port: 53, Transport: "udp"}}}})
	if err != nil {
		t.Fatal(err)
	}
	f.generationSequenceFor[r.ID]++
	id := uuid.New()
	at := time.Now().Add(-time.Second)
	f.exec(`UPDATE fqdn_resource_answer_generations SET state='retired',ended_at=$3 WHERE org_id=$1 AND resource_id=$2 AND state='active'`, f.org, r.ID, at)
	f.exec(`INSERT INTO fqdn_resource_answer_generations(id,org_id,resource_id,generation,resolver_node_id,resolver_site_id,resolver_config_id,resolver_profile_id,resolver_match_suffix,state,effective_ttl,resolved_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,'corp.test','pending','5 minutes',$9)`, id, f.org, r.ID, f.generationSequenceFor[r.ID], standby, f.site, cfg.ID, cfg.Profiles[0].ID, at)
	f.exec(`INSERT INTO fqdn_resource_generation_answers(generation_id,org_id,address) VALUES($1,$2,'10.20.0.11')`, id, f.org)
	f.exec(`UPDATE fqdn_resource_answer_generations SET state='active',activated_at=resolved_at,last_good_at=resolved_at WHERE id=$1`, id)
	if !f.snapshotIDs()[r.ID] {
		t.Fatal("fixture: the failover generation must be snapshot-eligible")
	}
	list, err := f.svc.List(f.ctx, f.org)
	if err != nil || len(list) != 1 || list[0].State != "healthy" || list[0].ResolvedByGateway == nil || list[0].ResolvedByGateway.ID != standby || list[0].ResolvedByGateway.Name != "Gateway two" {
		t.Fatalf("failover generation: %+v err=%v", list, err)
	}
	if d, err := f.svc.Detail(f.ctx, f.org, r.ID); err != nil || strings.Join(d.ActiveAnswers, ",") != "10.20.0.11" {
		t.Fatalf("failover detail answers: %v %v", d.ActiveAnswers, err)
	}
	f.groupRule(r.ID, "Engineering")
	if setting, err := f.svc.SettingImpact(f.ctx, f.org); err != nil || setting.EnforcementReadyRuleCount != 1 {
		t.Fatalf("a rule on a failover generation is enforcement-ready: %+v %v", setting, err)
	} else if impact, err := f.svc.Impact(f.ctx, f.org, r.ID); err != nil || !impact.GenerationWithdrawalRequired {
		t.Fatalf("a live failover generation must count as live: %+v %v (setting %+v)", impact, err, setting)
	}
}

// D24: the edit preview names the rules the edit affects.
func TestUX1EditPreviewNamesAffectedRules(t *testing.T) {
	f := newUX1Fixture(t, true)
	r := f.resource("Orders", "orders.corp.test")
	f.publish(r.ID, time.Now().Add(-time.Second), "5 minutes", "10.20.0.10")
	f.groupRule(r.ID, "Engineering")
	in := Input{Name: "Orders", FQDN: "billing.corp.test", Protocol: "tcp", PortLow: intPtr(443), PortHigh: intPtr(443), Context: &Context{SiteID: f.site, GatewayID: f.gateway}}
	p, err := f.svc.Preview(f.ctx, f.org, r.ID, in)
	if err != nil || len(p.ReferencingRules) != 1 || p.ReferencingRules[0].SourceName != "Engineering" || p.ReferencingRules[0].SourceKind != "group" {
		t.Fatalf("preview must name the affected rules: %+v err=%v", p.ReferencingRules, err)
	}
	if i, err := f.svc.Impact(f.ctx, f.org, r.ID); err != nil || len(i.ReferencingRules) != 1 || i.ReferencingRules[0].SourceName != "Engineering" {
		t.Fatalf("impact must name the rules: %+v err=%v", i.ReferencingRules, err)
	}
}

// D25: while a lookup the administrator caused (a new DNS profile, or an
// edited hostname, ports or gateway) runs, the resource says it is updating;
// a routine refresh does not. Healthy stays healthy while the active answers
// authorize traffic.
func TestUX1HealthyWhileUpdating(t *testing.T) {
	f := newUX1Fixture(t, true)
	r := f.resource("Orders", "orders.corp.test")
	f.publish(r.ID, time.Now().Add(-time.Second), "5 minutes", "10.20.0.10")
	ask := func(resource uuid.UUID, host string, config *uuid.UUID, version int64) uuid.UUID {
		t.Helper()
		id := uuid.New()
		if config == nil {
			f.exec(`INSERT INTO fqdn_gateway_dns_requests(request_id,protocol_version,org_id,resource_id,site_id,gateway_id,hostname,record_types,deadline) VALUES($1,1,$2,$3,$4,$5,$6,'["A"]',now()+interval '30 seconds')`, id, f.org, resource, f.site, f.gateway, host)
		} else {
			f.exec(`INSERT INTO fqdn_gateway_dns_requests(request_id,protocol_version,org_id,resource_id,site_id,gateway_id,hostname,record_types,deadline,resolver_config_id,resolver_config_version,resolver_endpoints) VALUES($1,1,$2,$3,$4,$5,$6,'["A"]',now()+interval '30 seconds',$7,$8,'[{"address":"10.53.0.53","port":53,"transport":"udp"}]')`, id, f.org, resource, f.site, f.gateway, host, *config, version)
		}
		return id
	}
	if got, _ := f.svc.Get(f.ctx, f.org, r.ID); got.State != "healthy" || got.Updating {
		t.Fatalf("settled: %+v", got)
	}
	// Routine refresh: same configuration as the active answers.
	routine := ask(r.ID, "orders.corp.test", &f.config, 1)
	if got, _ := f.svc.Get(f.ctx, f.org, r.ID); got.State != "healthy" || got.Updating {
		t.Fatalf("a routine refresh is not an update: state=%s updating=%v", got.State, got.Updating)
	}
	f.exec(`UPDATE fqdn_gateway_dns_requests SET state='expired',expired_at=now() WHERE request_id=$1`, routine)

	// DNS profile edit: the pending lookup uses the new configuration.
	cfg, err := f.svc.SetResolverProfiles(f.ctx, f.org, f.site, f.gateway, uuid.Nil, "ux1-test", "", []ResolverProfile{{Name: "Corp DNS", ProviderHint: "on_premises", ZoneSuffixes: []string{"corp.test"}, Endpoints: []ResolverEndpoint{{Address: "10.53.0.54", Port: 53, Transport: "udp"}}}})
	if err != nil {
		t.Fatal(err)
	}
	request := ask(r.ID, "orders.corp.test", &cfg.ID, cfg.Version)
	// Whatever the policy snapshot decides for the old answers, the list
	// agrees: healthy while they still authorize traffic, else resolving.
	want := "resolving"
	if f.snapshotIDs()[r.ID] {
		want = "healthy"
	}
	got, _ := f.svc.Get(f.ctx, f.org, r.ID)
	if got.State != want || !got.Updating {
		t.Fatalf("after a profile edit: state=%s (want %s) updating=%v", got.State, want, got.Updating)
	}
	if want == "healthy" {
		if d, _ := f.svc.Detail(f.ctx, f.org, r.ID); !d.Resource.Updating || len(d.ActiveAnswers) != 1 {
			t.Fatalf("detail while updating: %+v", d)
		}
	}
	// An overdue request is not a running lookup.
	f.exec(`UPDATE fqdn_gateway_dns_requests SET deadline=now()-interval '1 second' WHERE request_id=$1`, request)
	if got, _ := f.svc.Get(f.ctx, f.org, r.ID); got.Updating {
		t.Fatal("an overdue request is not an update in progress")
	}

	// Hostname edit: the old answers are withdrawn and the new lookup runs.
	edited := f.resource("Billing", "billing.corp.test")
	f.publish(edited.ID, time.Now().Add(-time.Second), "5 minutes", "10.20.0.11")
	in := Input{Name: "Billing", FQDN: "pay.corp.test", Protocol: "tcp", PortLow: intPtr(443), PortHigh: intPtr(443), Context: &Context{SiteID: f.site, GatewayID: f.gateway}}
	p, err := f.svc.Preview(f.ctx, f.org, edited.ID, in)
	if err != nil {
		t.Fatal(err)
	}
	in.ExpectedImpactToken = p.ExpectedImpactToken
	if _, err := f.svc.Update(f.ctx, f.org, edited.ID, in, uuid.Nil, "ux1-test", ""); err != nil {
		t.Fatal(err)
	}
	ask(edited.ID, "pay.corp.test", &cfg.ID, cfg.Version)
	if got, _ := f.svc.Get(f.ctx, f.org, edited.ID); got.State != "resolving" || !got.Updating {
		t.Fatalf("after a hostname edit: state=%s updating=%v", got.State, got.Updating)
	}

	// A first lookup is resolving, not updating.
	first := f.resource("Fresh", "fresh.corp.test")
	ask(first.ID, "fresh.corp.test", &cfg.ID, cfg.Version)
	if got, _ := f.svc.Get(f.ctx, f.org, first.ID); got.State != "resolving" || got.Updating {
		t.Fatalf("first lookup: %+v", got)
	}
}
