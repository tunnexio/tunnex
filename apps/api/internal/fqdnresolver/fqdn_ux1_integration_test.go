package fqdnresolver

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tunnexio/tunnex/apps/api/internal/testpostgres"
)

type ux1Fixture struct {
	ctx                                 context.Context
	pool                                *pgxpool.Pool
	store                               *PostgresStore
	org, site, gateway, config, profile uuid.UUID
	t                                   *testing.T
}

func newUX1Fixture(t *testing.T) *ux1Fixture {
	ctx, pool := testpostgres.New(t)
	f := &ux1Fixture{ctx: ctx, pool: pool, store: NewPostgresStore(pool), org: uuid.New(), site: uuid.New(), gateway: uuid.New(), config: uuid.New(), profile: uuid.New(), t: t}
	f.exec(`INSERT INTO organizations(id,name,slug,pool_cidr,fqdn_resources_enabled) VALUES($1,'ux1',$2,'10.249.0.0/24',true)`, f.org, "ux1-"+f.org.String())
	f.exec(`INSERT INTO sites(id,org_id,name) VALUES($1,$2,'selected')`, f.site, f.org)
	f.exec(`INSERT INTO site_subnets(site_id,cidr,status) VALUES($1,'10.53.0.0/24','approved')`, f.site)
	f.exec(`INSERT INTO site_subnets(site_id,cidr,status) VALUES($1,'10.54.0.0/24','pending')`, f.site)
	f.exec(`INSERT INTO nodes(id,org_id,name,cert_serial,site_id) VALUES($1,$2,'ux1-gateway',$3,$4)`, f.gateway, f.org, "ux1-"+f.gateway.String(), f.site)
	f.exec(`INSERT INTO fqdn_resolver_context_configs(id,org_id,site_id,gateway_id,version,state) VALUES($1,$2,$3,$4,1,'active')`, f.config, f.org, f.site, f.gateway)
	f.exec(`INSERT INTO fqdn_resolver_context_profiles(id,config_id,org_id,ordinal,name,provider_hint) VALUES($1,$2,$3,0,'Private DNS','azure')`, f.profile, f.config, f.org)
	f.exec(`INSERT INTO fqdn_resolver_context_profile_suffixes(profile_id,config_id,org_id,suffix) VALUES($1,$2,$3,'private.test')`, f.profile, f.config, f.org)
	f.exec(`INSERT INTO fqdn_resolver_context_profile_endpoints(profile_id,org_id,ordinal,address,port,transport) VALUES($1,$2,0,'10.53.0.53',53,'udp')`, f.profile, f.org)
	return f
}

func (f *ux1Fixture) exec(q string, args ...any) {
	f.t.Helper()
	if _, err := f.pool.Exec(f.ctx, q, args...); err != nil {
		f.t.Fatal("fixture statement refused: ", err, q)
	}
}

func (f *ux1Fixture) clock() time.Time {
	f.t.Helper()
	var now time.Time
	if err := f.pool.QueryRow(f.ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		f.t.Fatal(err)
	}
	return now
}

func (f *ux1Fixture) work(name string) Work {
	f.t.Helper()
	resource := uuid.New()
	hostname := name + ".private.test"
	f.exec(`INSERT INTO fqdn_resources(id,org_id,name,fqdn,resolver_site_id,resolver_node_id) VALUES($1,$2,$3,$4,$5,$6)`, resource, f.org, name, hostname, f.site, f.gateway)
	return Work{OrgID: f.org, ResourceID: resource, Hostname: hostname, Context: Context{ResolverID: f.site.String(), GatewayID: f.gateway.String()}, ResolverConfig: ResolverConfig{ID: f.config.String(), Version: 1, ProfileID: f.profile.String(), ProfileName: "Private DNS", ProfileProvider: "azure", MatchedSuffix: "private.test", Endpoints: []ResolverEndpoint{{Address: addr("10.53.0.53"), Port: 53, Transport: "udp"}}}}
}

func (f *ux1Fixture) active(resource uuid.UUID) (ActiveGeneration, bool) {
	f.t.Helper()
	rows, err := f.store.ActiveGenerations(f.ctx, f.org)
	if err != nil {
		f.t.Fatal(err)
	}
	for _, g := range rows {
		if g.ResourceID == resource {
			return g, true
		}
	}
	return ActiveGeneration{}, false
}

// D12 with a 1-hour TTL: a failure at the 80 % refresh keeps the last good answers, unchanged, for at most
// 5 minutes after the failure, not until the TTL expiry 12 minutes later. A second failure does not extend
// it. After the bound the store refuses and the scheduler withdraws.
func TestFQDNUX1GraceIsBoundedByFailurePlusFiveMinutes(t *testing.T) {
	f := newUX1Fixture(t)
	now := f.clock()

	// Failure happened just now: grace is live, bounded at failure + 5 min (TTL expiry would be +12 min).
	w := f.work("live")
	resolved := now.Add(-48 * time.Minute)
	if err := f.store.Publish(f.ctx, w, Generation{TTL: time.Hour, ResolvedAt: resolved, Addresses: []netip.Addr{addr("10.53.0.80")}}); err != nil {
		t.Fatal(err)
	}
	w.ExpectedGeneration = 1
	failure := now
	kept, err := f.store.Grace(f.ctx, w, failure)
	if err != nil || !kept {
		t.Fatalf("grace must start on the first failure: kept=%v err=%v", kept, err)
	}
	g, ok := f.active(w.ResourceID)
	if !ok {
		t.Fatal("the last good answers must stay active during the grace")
	}
	if got := g.ResolvedAt.Add(g.TTL); !got.Equal(failure.Add(GraceMax)) {
		t.Fatalf("grace must end at failure+5m (%s), got %s", failure.Add(GraceMax), got)
	}
	if len(g.Addresses) != 1 || g.Addresses[0] != addr("10.53.0.80") {
		t.Fatalf("grace must keep exactly the last good answers: %v", g.Addresses)
	}
	var lastGood time.Time
	if err := f.pool.QueryRow(f.ctx, `SELECT last_good_at FROM fqdn_resource_answer_generations WHERE resource_id=$1 AND state='active'`, w.ResourceID).Scan(&lastGood); err != nil || !lastGood.Equal(resolved) {
		t.Fatalf("grace generation must remember the last successful resolve %s, got %s %v", resolved, lastGood, err)
	}
	// A second failure inside the grace keeps it as is: no new generation, same bound.
	w.ExpectedGeneration = 2
	if kept, err := f.store.Grace(f.ctx, w, failure.Add(time.Minute)); err != nil || !kept {
		t.Fatalf("a second failure inside the grace must keep it: %v %v", kept, err)
	}
	var generations int
	if err := f.pool.QueryRow(f.ctx, `SELECT max(generation) FROM fqdn_resource_answer_generations WHERE resource_id=$1`, w.ResourceID).Scan(&generations); err != nil || generations != 2 {
		t.Fatalf("a repeated failure must not extend the grace with a new generation, max generation %d", generations)
	}
	// After the bound the store refuses; withdrawal follows.
	if _, err := f.store.Grace(f.ctx, w, failure.Add(GraceMax)); !errors.Is(err, ErrGraceOver) {
		t.Fatalf("grace past its bound must be refused, got %v", err)
	}

	// The failure was 5 min 1 s ago: the generation is no longer eligible even though the original
	// 1-hour TTL has 7 more minutes to run.
	w = f.work("expired")
	if err := f.store.Publish(f.ctx, w, Generation{TTL: time.Hour, ResolvedAt: now.Add(-53*time.Minute - time.Second), Addresses: []netip.Addr{addr("10.53.0.81")}}); err != nil {
		t.Fatal(err)
	}
	w.ExpectedGeneration = 1
	if _, err := f.store.Grace(f.ctx, w, now.Add(-GraceMax-time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.active(w.ResourceID); ok {
		t.Fatal("the grace must end 5 minutes after the failure, not at the TTL expiry")
	}

	// A failure after the TTL already expired: bounded by TTL expiry + 5 min.
	w = f.work("late")
	if err := f.store.Publish(f.ctx, w, Generation{TTL: time.Minute, ResolvedAt: now.Add(-3 * time.Minute), Addresses: []netip.Addr{addr("10.53.0.82")}}); err != nil {
		t.Fatal(err)
	}
	w.ExpectedGeneration = 1
	if _, err := f.store.Grace(f.ctx, w, now); err != nil {
		t.Fatal(err)
	}
	if g, ok := f.active(w.ResourceID); !ok || !g.ResolvedAt.Add(g.TTL).Equal(now.Add(-3*time.Minute).Add(time.Minute+GraceMax)) {
		t.Fatalf("grace after TTL expiry must end at TTL expiry + 5m, got %+v ok=%v", g, ok)
	}
	w.ExpectedGeneration = 2
	if _, err := f.store.Grace(f.ctx, w, now.Add(4*time.Minute)); !errors.Is(err, ErrGraceOver) {
		t.Fatalf("grace must end at TTL expiry + 5m, got %v", err)
	}

	// Nothing active: refused so the scheduler withdraws.
	w = f.work("none")
	if _, err := f.store.Grace(f.ctx, w, now); !errors.Is(err, ErrNoActiveGeneration) {
		t.Fatalf("grace with no active generation must be refused, got %v", err)
	}
}

// D1 storage: an all-dropped answer withdraws with failure_code outside_approved_ranges and the dropped
// addresses in dropped_addresses of that withdrawn row; a partial drop publishes the accepted answers and
// records the refused ones on the published generation.
func TestFQDNUX1OutsideApprovedRangesRecordsDroppedAddresses(t *testing.T) {
	f := newUX1Fixture(t)
	w := f.work("outside")
	if err := f.store.Publish(f.ctx, w, Generation{TTL: time.Minute, ResolvedAt: f.clock(), Addresses: []netip.Addr{addr("10.53.0.80")}, Dropped: []netip.Addr{addr("172.16.5.4")}}); err != nil {
		t.Fatal(err)
	}
	latest := func() (state, code string, answers, droppedText []string) {
		t.Helper()
		var c *string
		if err := f.pool.QueryRow(f.ctx, `SELECT g.state,g.failure_code,ARRAY(SELECT host(a.address) FROM fqdn_resource_generation_answers a WHERE a.generation_id=g.id ORDER BY a.address),ARRAY(SELECT host(x) FROM unnest(g.dropped_addresses) x ORDER BY x) FROM fqdn_resource_answer_generations g WHERE g.resource_id=$1 ORDER BY g.generation DESC LIMIT 1`, w.ResourceID).Scan(&state, &c, &answers, &droppedText); err != nil {
			t.Fatal(err)
		}
		if c != nil {
			code = *c
		}
		return
	}
	if state, _, answers, dropped := latest(); state != "active" || len(answers) != 1 || answers[0] != "10.53.0.80" || len(dropped) != 1 || dropped[0] != "172.16.5.4" {
		t.Fatalf("partial drop: %s answers %v dropped %v", state, answers, dropped)
	}
	w.ExpectedGeneration = 1
	if err := f.store.WithdrawOutsideApprovedRanges(f.ctx, w, []netip.Addr{addr("10.249.0.10"), addr("172.16.5.5")}, f.clock()); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.active(w.ResourceID); ok {
		t.Fatal("an all-dropped answer must withdraw the active generation")
	}
	state, code, answers, dropped := latest()
	if state != "withdrawn" || code != string(WithdrawalOutsideApprovedRanges) || len(answers) != 0 || len(dropped) != 2 || dropped[0] != "10.249.0.10" || dropped[1] != "172.16.5.5" {
		t.Fatalf("latest row = %s/%s answers %v dropped %v", state, code, answers, dropped)
	}
}

// D1 policy source: Due derives the filter from persisted state only. Approved = the selected site's
// APPROVED subnets (a pending subnet does not count); refused = the device pool and other Tunnex ranges.
func TestFQDNUX1DueDerivesAnswerPolicy(t *testing.T) {
	f := newUX1Fixture(t)
	w := f.work("policy")
	due, err := f.store.Due(f.ctx, f.clock(), 10)
	if err != nil {
		t.Fatal(err)
	}
	var got *AnswerPolicy
	for _, d := range due {
		if d.ResourceID == w.ResourceID {
			got = d.AnswerPolicy
		}
	}
	if got == nil {
		t.Fatal("Due must always attach an answer policy")
	}
	accepted, dropped := got.Filter([]netip.Addr{addr("10.53.0.80"), addr("10.54.0.80"), addr("10.249.0.10")})
	if len(accepted) != 0 || len(dropped) != 3 {
		// the pool address taints the IPv4 family
		t.Fatalf("pool answer must taint the family: accepted %v dropped %v", accepted, dropped)
	}
	accepted, dropped = got.Filter([]netip.Addr{addr("10.53.0.80"), addr("10.54.0.80")})
	if len(accepted) != 1 || accepted[0] != addr("10.53.0.80") || len(dropped) != 1 {
		t.Fatalf("only the approved subnet may open: accepted %v dropped %v", accepted, dropped)
	}
}

// D7: the exported eligibility predicate and ActiveGenerations select exactly the same rows over the same
// fixtures (fresh, expired, revoked gateway, grace, withdrawn).
func TestFQDNUX1EligibilityPredicateMatchesSnapshot(t *testing.T) {
	f := newUX1Fixture(t)
	now := f.clock()
	publish := func(name string, resolved time.Time, ttl time.Duration) Work {
		w := f.work(name)
		if err := f.store.Publish(f.ctx, w, Generation{TTL: ttl, ResolvedAt: resolved, Addresses: []netip.Addr{addr("10.53.0.90")}}); err != nil {
			t.Fatal(err)
		}
		w.ExpectedGeneration = 1
		return w
	}
	publish("fresh", now, time.Minute)
	publish("expired", now.Add(-2*time.Hour), time.Minute)
	grace := publish("grace", now.Add(-48*time.Minute), time.Hour)
	if _, err := f.store.Grace(f.ctx, grace, now); err != nil {
		t.Fatal(err)
	}
	withdrawn := publish("withdrawn", now, time.Minute)
	if err := f.store.Withdraw(f.ctx, withdrawn, WithdrawalNXDOMAIN, f.clock()); err != nil {
		t.Fatal(err)
	}
	collect := func() (snapshot, predicate []uuid.UUID) {
		rows, err := f.store.ActiveGenerations(f.ctx, f.org)
		if err != nil {
			t.Fatal(err)
		}
		for _, g := range rows {
			snapshot = append(snapshot, g.ResourceID)
		}
		r, err := f.pool.Query(f.ctx, `SELECT r.id FROM fqdn_resources r JOIN fqdn_resource_answer_generations g ON g.org_id=r.org_id AND g.resource_id=r.id AND g.state='active' WHERE r.org_id=$1 AND `+SnapshotEligibleSQL+` ORDER BY r.id`, f.org)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		for r.Next() {
			var id uuid.UUID
			if err := r.Scan(&id); err != nil {
				t.Fatal(err)
			}
			predicate = append(predicate, id)
		}
		return snapshot, predicate
	}
	same := func(a, b []uuid.UUID) bool {
		if len(a) != len(b) {
			return false
		}
		for i := range a {
			if a[i] != b[i] {
				return false
			}
		}
		return true
	}
	snap, pred := collect()
	if len(snap) != 2 || !same(snap, pred) {
		t.Fatalf("snapshot %v predicate %v (want fresh + grace in both)", snap, pred)
	}
	f.exec(`UPDATE nodes SET revoked_at=clock_timestamp() WHERE id=$1`, f.gateway)
	snap, pred = collect()
	if len(snap) != 0 || !same(snap, pred) {
		t.Fatalf("revoked gateway: snapshot %v predicate %v", snap, pred)
	}
}

// D4 contract with the resources service: after a resource_edited withdrawal the resource is due again at
// once (no 30 s retry wait); any other withdrawal still waits retryAfter. archived/resource_edited are
// approved causes.
func TestFQDNUX1EditedResourceIsDueAtOnce(t *testing.T) {
	f := newUX1Fixture(t)
	edited, failed := f.work("edited"), f.work("failed")
	for _, w := range []Work{edited, failed} {
		if err := f.store.Publish(f.ctx, w, Generation{TTL: time.Hour, ResolvedAt: f.clock(), Addresses: []netip.Addr{addr("10.53.0.80")}}); err != nil {
			t.Fatal(err)
		}
	}
	edited.ExpectedGeneration, failed.ExpectedGeneration = 1, 1
	if err := f.store.Withdraw(f.ctx, edited, WithdrawalResourceEdited, f.clock()); err != nil {
		t.Fatal(err)
	}
	if err := f.store.Withdraw(f.ctx, failed, WithdrawalSERVFAIL, f.clock()); err != nil {
		t.Fatal(err)
	}
	due, err := f.store.Due(f.ctx, f.clock(), 10)
	if err != nil {
		t.Fatal(err)
	}
	got := map[uuid.UUID]bool{}
	for _, d := range due {
		got[d.ResourceID] = true
	}
	if !got[edited.ResourceID] || got[failed.ResourceID] {
		t.Fatalf("edited must be due at once, a failure must wait: %v", got)
	}
	if !approvedWithdrawalCause(WithdrawalArchived) || !approvedWithdrawalCause(WithdrawalResourceEdited) {
		t.Fatal("service-written causes must be approved")
	}
}

// Review finding 3: a grace generation is due at its end only, not on every wake in its last 20 %, so the
// scheduler does not re-query a failing gateway until the grace is over.
func TestFQDNUX1GraceGenerationIsDueAtItsEndOnly(t *testing.T) {
	f := newUX1Fixture(t)
	now := f.clock()
	w := f.work("grace-due")
	if err := f.store.Publish(f.ctx, w, Generation{TTL: time.Hour, ResolvedAt: now.Add(-48 * time.Minute), Addresses: []netip.Addr{addr("10.53.0.80")}}); err != nil {
		t.Fatal(err)
	}
	w.ExpectedGeneration = 1
	if _, err := f.store.Grace(f.ctx, w, now); err != nil {
		t.Fatal(err)
	}
	isDue := func(at time.Time, headroom time.Duration) bool {
		t.Helper()
		due, err := f.store.DueForRefresh(f.ctx, at, 10, headroom)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range due {
			if d.ResourceID == w.ResourceID {
				return true
			}
		}
		return false
	}
	if isDue(now.Add(4*time.Minute+30*time.Second), 175*time.Second) {
		t.Fatal("a grace generation must not be due before its end")
	}
	if !isDue(now.Add(GraceMax), 175*time.Second) {
		t.Fatal("a grace generation must be due at its end")
	}
	next, err := f.store.NextRefreshAt(f.ctx)
	if err != nil || !next.Equal(now.Add(GraceMax)) {
		t.Fatalf("next wake must be the grace end %s, got %s %v", now.Add(GraceMax), next, err)
	}
}

// One answer-policy implementation: Due attaches exactly what AnswerPolicyForResource builds.
func TestFQDNUX1AnswerPolicyForResourceMatchesDue(t *testing.T) {
	f := newUX1Fixture(t)
	w := f.work("policy-export")
	exported, err := AnswerPolicyForResource(f.ctx, f.pool, f.org, w.ResourceID)
	if err != nil {
		t.Fatal(err)
	}
	due, err := f.store.Due(f.ctx, f.clock(), 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range due {
		if d.ResourceID == w.ResourceID {
			if d.AnswerPolicy == nil || !samePrefixes(d.AnswerPolicy.Approved, exported.Approved) || !samePrefixes(d.AnswerPolicy.Refused, exported.Refused) {
				t.Fatalf("Due %+v != exported %+v", d.AnswerPolicy, exported)
			}
			if len(exported.Approved) != 1 || exported.Approved[0].String() != "10.53.0.0/24" {
				t.Fatalf("approved = %v", exported.Approved)
			}
			return
		}
	}
	t.Fatal("resource not due")
}

func samePrefixes(a, b []netip.Prefix) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// D17: the selected gateway goes offline (no report within 90 s); another online gateway of the same site
// with the same forwarding resolver configuration resolves with the same profile, the grant stays, and the
// selected gateway takes over again when it is back. An incompatible gateway is never used.
func TestFQDNUX1ResolverFailoverToCompatibleSiteGateway(t *testing.T) {
	f := newUX1Fixture(t)
	standby, standbyConfig, standbyProfile := uuid.New(), uuid.New(), uuid.New()
	f.exec(`INSERT INTO nodes(id,org_id,name,cert_serial,site_id,policy_reported_at) VALUES($1,$2,'ux1-standby',$3,$4,clock_timestamp())`, standby, f.org, "ux1-"+standby.String(), f.site)
	f.exec(`INSERT INTO fqdn_resolver_context_configs(id,org_id,site_id,gateway_id,version,state) VALUES($1,$2,$3,$4,1,'active')`, standbyConfig, f.org, f.site, standby)
	f.exec(`INSERT INTO fqdn_resolver_context_profiles(id,config_id,org_id,ordinal,name,provider_hint) VALUES($1,$2,$3,0,'Private DNS','azure')`, standbyProfile, standbyConfig, f.org)
	f.exec(`INSERT INTO fqdn_resolver_context_profile_suffixes(profile_id,config_id,org_id,suffix) VALUES($1,$2,$3,'private.test')`, standbyProfile, standbyConfig, f.org)
	f.exec(`INSERT INTO fqdn_resolver_context_profile_endpoints(profile_id,org_id,ordinal,address,port,transport) VALUES($1,$2,0,'10.53.0.53',53,'udp')`, standbyProfile, f.org)
	f.exec(`UPDATE nodes SET policy_reported_at=clock_timestamp()-interval '10 minutes' WHERE id=$1`, f.gateway) // selected is offline
	w := f.work("failover")
	pick := func() Work {
		t.Helper()
		due, err := f.store.Due(f.ctx, f.clock(), 10)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range due {
			if d.ResourceID == w.ResourceID {
				return d
			}
		}
		return Work{}
	}
	d := pick()
	if d.Context.GatewayID != standby.String() || d.ResolverConfig.ID != standbyConfig.String() || d.ResolverConfig.ProfileID != standbyProfile.String() {
		t.Fatalf("offline selected gateway must fail over to the compatible standby: %+v", d.Context)
	}
	// The DNS RPC to the standby is accepted by the mailbox.
	mailbox := NewPostgresGatewayDNSMailbox(f.pool)
	request := GatewayDNSRequest{RequestID: uuid.New(), Version: GatewayDNSRPCVersion, OrgID: f.org, ResourceID: w.ResourceID, SiteID: f.site, GatewayID: standby, ResolverConfigID: standbyConfig, ResolverConfigVersion: 1, ResolverProfileID: standbyProfile, ResolverMatchSuffix: "private.test", ResolverEndpoints: d.ResolverConfig.Endpoints, Hostname: w.Hostname, RecordTypes: []RecordType{TypeA, TypeAAAA}, Deadline: time.Now().Add(time.Minute)}
	f.exec(`UPDATE nodes SET capabilities='{"dns_resolve_rpc_version":2}' WHERE id=$1`, standby)
	if err := mailbox.Enqueue(f.ctx, request); err != nil {
		t.Fatal("failover DNS request refused: ", err)
	}
	if pending, err := mailbox.PendingForGateway(f.ctx, f.org, standby, 10); err != nil || len(pending) != 1 {
		t.Fatalf("failover DNS request must be deliverable to the standby: %v %v", pending, err)
	}
	if err := f.store.Publish(f.ctx, d, Generation{TTL: time.Minute, ResolvedAt: f.clock(), Addresses: []netip.Addr{addr("10.53.0.80")}}); err != nil {
		t.Fatal("failover publication refused: ", err)
	}
	g, ok := f.active(w.ResourceID)
	if !ok || g.Context.GatewayID != standby.String() {
		t.Fatalf("the grant must stay, resolved by the standby: %+v %v", g, ok)
	}
	if again := pick(); again.ResourceID != uuid.Nil {
		t.Fatal("a fresh failover generation must not be due again while the selected gateway is offline")
	}
	// Selected gateway back: due at once, on the selected gateway; the standby's grant holds meanwhile.
	f.exec(`UPDATE nodes SET policy_reported_at=clock_timestamp() WHERE id=$1`, f.gateway)
	back := pick()
	if back.Context.GatewayID != f.gateway.String() || back.ResolverConfig.ID != f.config.String() {
		t.Fatalf("the selected gateway must resolve again when back: %+v", back.Context)
	}
	if _, ok := f.active(w.ResourceID); !ok {
		t.Fatal("the standby's generation must hold until the selected gateway publishes")
	}
	if err := f.store.Publish(f.ctx, back, Generation{TTL: time.Minute, ResolvedAt: f.clock(), Addresses: []netip.Addr{addr("10.53.0.80")}}); err != nil {
		t.Fatal(err)
	}
	if g, ok := f.active(w.ResourceID); !ok || g.Context.GatewayID != f.gateway.String() {
		t.Fatalf("selected gateway generation must replace the standby's: %+v", g)
	}
	// Incompatible standby (different DNS server): no failover.
	f.exec(`UPDATE nodes SET policy_reported_at=clock_timestamp()-interval '10 minutes' WHERE id=$1`, f.gateway)
	f.exec(`UPDATE fqdn_resolver_context_configs SET state='retired',retired_at=now() WHERE id=$1`, standbyConfig)
	other, otherProfile := uuid.New(), uuid.New()
	f.exec(`INSERT INTO fqdn_resolver_context_configs(id,org_id,site_id,gateway_id,version,state) VALUES($1,$2,$3,$4,2,'active')`, other, f.org, f.site, standby)
	f.exec(`INSERT INTO fqdn_resolver_context_profiles(id,config_id,org_id,ordinal,name,provider_hint) VALUES($1,$2,$3,0,'Private DNS','azure')`, otherProfile, other, f.org)
	f.exec(`INSERT INTO fqdn_resolver_context_profile_suffixes(profile_id,config_id,org_id,suffix) VALUES($1,$2,$3,'private.test')`, otherProfile, other, f.org)
	f.exec(`INSERT INTO fqdn_resolver_context_profile_endpoints(profile_id,org_id,ordinal,address,port,transport) VALUES($1,$2,0,'10.53.0.54',53,'udp')`, otherProfile, f.org)
	f.exec(`UPDATE fqdn_resource_answer_generations SET state='withdrawn',ended_at=clock_timestamp()-interval '1 hour',failure_code='servfail' WHERE resource_id=$1 AND state='active'`, w.ResourceID)
	if d := pick(); d.ResourceID != uuid.Nil && d.Context.GatewayID == standby.String() {
		t.Fatal("an incompatible gateway must never resolve for the selected one")
	}
}

// D23: saving a DNS profile (a new active resolver configuration on the gateway) makes a resource whose
// latest generation was withdrawn under the old configuration due at once, not after the 30 s retry. A
// withdrawal under the current configuration still waits the retry, and so does one with no configuration.
func TestFQDNUX1ProfileSaveMakesWithdrawnResourceDueAtOnce(t *testing.T) {
	f := newUX1Fixture(t)
	w := f.work("profile-save")
	if err := f.store.Withdraw(f.ctx, w, WithdrawalOutsideApprovedRanges, f.clock()); err != nil {
		t.Fatal(err)
	}
	isDue := func() bool {
		t.Helper()
		due, err := f.store.Due(f.ctx, f.clock(), 10)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range due {
			if d.ResourceID == w.ResourceID {
				return true
			}
		}
		return false
	}
	if isDue() {
		t.Fatal("a fresh withdrawal under the current configuration must wait the retry")
	}
	// Save the profile: retire version 1, activate version 2 (one transaction, as the API does).
	next, profile := uuid.New(), uuid.New()
	tx, err := f.pool.Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`UPDATE fqdn_resolver_context_configs SET state='retired',retired_at=now() WHERE id=$1`, []any{f.config}},
		{`INSERT INTO fqdn_resolver_context_configs(id,org_id,site_id,gateway_id,version,state) VALUES($1,$2,$3,$4,2,'active')`, []any{next, f.org, f.site, f.gateway}},
		{`INSERT INTO fqdn_resolver_context_profiles(id,config_id,org_id,ordinal,name,provider_hint) VALUES($1,$2,$3,0,'Private DNS','azure')`, []any{profile, next, f.org}},
		{`INSERT INTO fqdn_resolver_context_profile_suffixes(profile_id,config_id,org_id,suffix) VALUES($1,$2,$3,'private.test')`, []any{profile, next, f.org}},
		{`INSERT INTO fqdn_resolver_context_profile_endpoints(profile_id,org_id,ordinal,address,port,transport) VALUES($1,$2,0,'10.53.0.54',53,'udp')`, []any{profile, f.org}},
	} {
		if _, err := tx.Exec(f.ctx, q.sql, q.args...); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	if !isDue() {
		t.Fatal("a profile save must make the withdrawn resource due at once")
	}
	if next, err := f.store.NextRefreshAt(f.ctx); err != nil || next.After(f.clock()) {
		t.Fatalf("the scheduler must wake at once after a profile save, next=%s %v", next, err)
	}
	// Withdrawn again under the new configuration: back to the normal retry wait.
	w.ExpectedGeneration = 1
	w.ResolverConfig.ID, w.ResolverConfig.Version, w.ResolverConfig.ProfileID = next.String(), 2, profile.String()
	if err := f.store.Withdraw(f.ctx, w, WithdrawalOutsideApprovedRanges, f.clock()); err != nil {
		t.Fatal(err)
	}
	if isDue() {
		t.Fatal("a withdrawal under the new configuration must wait the retry again")
	}
	// No active configuration at all: not due every tick.
	f.exec(`UPDATE fqdn_resolver_context_configs SET state='retired',retired_at=now() WHERE id=$1`, next)
	if isDue() {
		t.Fatal("with no active configuration the resource must not spin")
	}
}

// D25: saving a DNS profile retires the old configuration. A generation resolved under it keeps access
// until the replacement generation publishes, at most 60 s after the replacement (and never past its own
// TTL), and only while the new configuration still has a profile on that gateway whose suffix matches
// the hostname. Removing the suffix stops it at once.
func TestFQDNUX1ProfileSaveKeepsAccessUntilReplacement(t *testing.T) {
	f := newUX1Fixture(t)
	w := f.work("keep")
	if err := f.store.Publish(f.ctx, w, Generation{TTL: time.Hour, ResolvedAt: f.clock(), Addresses: []netip.Addr{addr("10.53.0.80")}}); err != nil {
		t.Fatal(err)
	}
	save := func(version int64, suffix string, retiredAgo time.Duration) uuid.UUID {
		t.Helper()
		next, profile := uuid.New(), uuid.New()
		tx, err := f.pool.Begin(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(f.ctx)
		for _, q := range []struct {
			sql  string
			args []any
		}{
			{`UPDATE fqdn_resolver_context_configs SET state='retired',retired_at=clock_timestamp()-$2::interval WHERE org_id=$1 AND gateway_id=$3 AND state='active'`, []any{f.org, retiredAgo.String(), f.gateway}},
			{`INSERT INTO fqdn_resolver_context_configs(id,org_id,site_id,gateway_id,version,state) VALUES($1,$2,$3,$4,$5,'active')`, []any{next, f.org, f.site, f.gateway, version}},
			{`INSERT INTO fqdn_resolver_context_profiles(id,config_id,org_id,ordinal,name,provider_hint) VALUES($1,$2,$3,0,'Private DNS','azure')`, []any{profile, next, f.org}},
			{`INSERT INTO fqdn_resolver_context_profile_suffixes(profile_id,config_id,org_id,suffix) VALUES($1,$2,$3,$4)`, []any{profile, next, f.org, suffix}},
			{`INSERT INTO fqdn_resolver_context_profile_endpoints(profile_id,org_id,ordinal,address,port,transport) VALUES($1,$2,0,'10.53.0.54',53,'udp')`, []any{profile, f.org}},
		} {
			if _, err := tx.Exec(f.ctx, q.sql, q.args...); err != nil {
				t.Fatal(err)
			}
		}
		if err := tx.Commit(f.ctx); err != nil {
			t.Fatal(err)
		}
		return next
	}
	save(2, "private.test", 0)
	if _, ok := f.active(w.ResourceID); !ok {
		t.Fatal("a profile edit that still serves the hostname must keep access until the new generation")
	}
	f.exec(`UPDATE fqdn_resolver_context_configs SET retired_at=clock_timestamp()-interval '61 seconds' WHERE id=$1`, f.config)
	if _, ok := f.active(w.ResourceID); ok {
		t.Fatal("the old generation must stop 60 s after the replacement")
	}
	f.exec(`UPDATE fqdn_resolver_context_configs SET retired_at=clock_timestamp() WHERE id=$1`, f.config)
	save(3, "other.test", 0) // version 2 retires now; version 3 no longer serves private.test
	if _, ok := f.active(w.ResourceID); ok {
		t.Fatal("a profile that no longer serves the hostname must stop access at once")
	}
}
