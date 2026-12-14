package fqdnresolver

import (
	"context"
	"net/netip"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tunnexio/tunnex/apps/api/db"
)

type committedHook struct {
	t        *testing.T
	pool     *pgxpool.Pool
	resource uuid.UUID
	publish  int
	withdraw int
}

func (h *committedHook) Published(ctx context.Context, _ Work, _ Generation) {
	h.t.Helper()
	var active int
	if err := h.pool.QueryRow(ctx, `SELECT count(*) FROM fqdn_resource_answer_generations WHERE resource_id=$1 AND state='active'`, h.resource).Scan(&active); err != nil || active != 1 {
		h.t.Fatalf("publish callback ran before commit: active=%d err=%v", active, err)
	}
	h.publish++
}
func (h *committedHook) Withdrawn(ctx context.Context, _ Work, _ WithdrawalCause, _ time.Time) {
	h.t.Helper()
	var active int
	if err := h.pool.QueryRow(ctx, `SELECT count(*) FROM fqdn_resource_answer_generations WHERE resource_id=$1 AND state='active'`, h.resource).Scan(&active); err != nil || active != 0 {
		h.t.Fatalf("withdraw callback ran before commit: active=%d err=%v", active, err)
	}
	h.withdraw++
}

// This proof always creates and destroys its own database. It never points at
// the database named by TUNNEX_TEST_DATABASE_URL, which must therefore be an
// administrative URL to a disposable PostgreSQL instance.
func TestPostgresStorePublishesAndWithdrawsAtomically(t *testing.T) {
	adminURL := os.Getenv("TUNNEX_TEST_DATABASE_URL")
	if adminURL == "" {
		t.Skip("set TUNNEX_TEST_DATABASE_URL to run disposable Postgres store proof")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	admin, err := pgxpool.New(ctx, adminURL)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	base, err := url.Parse(adminURL)
	if err != nil {
		t.Fatal(err)
	}
	name := "tnx_s21_scheduler_" + uuid.NewString()[:8]
	if _, err = admin.Exec(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = admin.Exec(context.Background(), "DROP DATABASE IF EXISTS "+name+" WITH (FORCE)") })
	testURL := *base
	testURL.Path = "/" + name
	if err := db.MigrateTo(testURL.String(), 232); err != nil {
		t.Fatal(err)
	}
	pool, err := pgxpool.New(ctx, testURL.String())
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}

	org, site, gateway, resource := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	exec(`INSERT INTO organizations(id,name,slug,pool_cidr,fqdn_resources_enabled) VALUES($1,'scheduler test',$2,'10.249.0.0/24',true)`, org, "scheduler-"+org.String()[:8])
	exec(`INSERT INTO sites(id,org_id,name) VALUES($1,$2,'selected')`, site, org)
	exec(`INSERT INTO nodes(id,org_id,name,cert_serial,site_id) VALUES($1,$2,'gateway',$3,$4)`, gateway, org, "scheduler-"+gateway.String(), site)
	exec(`INSERT INTO fqdn_resources(id,org_id,name,fqdn,resolver_site_id,resolver_node_id) VALUES($1,$2,'orders','orders.internal',$3,$4)`, resource, org, site, gateway)
	config := uuid.New()
	profile := uuid.New()
	exec(`INSERT INTO fqdn_resolver_context_configs(id,org_id,site_id,gateway_id,version,state) VALUES($1,$2,$3,$4,1,'active')`, config, org, site, gateway)
	// The compatibility projection deliberately differs from the selected
	// profile. Lane 3 must never read this first-profile/legacy table by mistake.
	exec(`INSERT INTO fqdn_resolver_context_endpoints(config_id,org_id,ordinal,address,port,transport) VALUES($1,$2,0,'10.53.0.250'::inet,53,'udp')`, config, org)
	exec(`INSERT INTO fqdn_resolver_context_profiles(id,config_id,org_id,ordinal,name,provider_hint) VALUES($1,$2,$3,0,'Private internal','aws')`, profile, config, org)
	exec(`INSERT INTO fqdn_resolver_context_profile_suffixes(profile_id,config_id,org_id,suffix) VALUES($1,$2,$3,'internal')`, profile, config, org)
	exec(`INSERT INTO fqdn_resolver_context_profile_endpoints(profile_id,org_id,ordinal,address,port,transport) VALUES($1,$2,0,'10.53.0.53'::inet,53,'udp')`, profile, org)
	otherProfile := uuid.New()
	exec(`INSERT INTO fqdn_resolver_context_profiles(id,config_id,org_id,ordinal,name,provider_hint) VALUES($1,$2,$3,1,'Other private DNS','azure')`, otherProfile, config, org)
	exec(`INSERT INTO fqdn_resolver_context_profile_suffixes(profile_id,config_id,org_id,suffix) VALUES($1,$2,$3,'other.internal')`, otherProfile, config, org)
	exec(`INSERT INTO fqdn_resolver_context_profile_endpoints(profile_id,org_id,ordinal,address,port,transport) VALUES($1,$2,0,'10.53.0.99'::inet,53,'udp')`, otherProfile, org)

	hook := &committedHook{t: t, pool: pool, resource: resource}
	store := NewPostgresStore(pool).WithAfterCommit(hook)
	w := Work{OrgID: org, ResourceID: resource, Hostname: "orders.internal", Context: Context{ResolverID: site.String(), GatewayID: gateway.String()}, ResolverConfig: ResolverConfig{ID: config.String(), Version: 1, ProfileID: profile.String(), ProfileName: "Private internal", ProfileProvider: "aws", MatchedSuffix: "internal", Endpoints: []ResolverEndpoint{{Address: addr("10.53.0.53"), Port: 53, Transport: "udp"}}}}
	var now time.Time
	if err := pool.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal("read owned database clock", err)
	}
	if err := store.Publish(ctx, w, Generation{TTL: time.Minute, ResolvedAt: now, Addresses: []netip.Addr{addr("10.2.3.4"), addr("fd00::4")}}); err != nil {
		t.Fatal(err)
	}
	// Scheduling lookahead admits only active work; actual clock/retry scope stays unchanged.
	if early, err := store.DueForRefresh(ctx, now.Add(9*time.Second), 10, 50*time.Second); err != nil || len(early) != 0 {
		t.Fatalf("refresh before headroom boundary: %v %v", early, err)
	}
	if early, err := store.DueForRefresh(ctx, now.Add(10*time.Second), 10, 50*time.Second); err != nil || len(early) != 1 || early[0].ResourceID != resource {
		t.Fatalf("active refresh headroom boundary missing: %v %v", early, err)
	}
	exec(`UPDATE organizations SET fqdn_resources_enabled=false WHERE id=$1`, org)
	if early, err := store.DueForRefresh(ctx, now.Add(10*time.Second), 10, time.Hour); err != nil || len(early) != 0 {
		t.Fatalf("headroom bypassed organization eligibility: %v %v", early, err)
	}
	exec(`UPDATE organizations SET fqdn_resources_enabled=true WHERE id=$1`, org)
	second := uuid.New()
	exec(`INSERT INTO fqdn_resources(id,org_id,name,fqdn,resolver_site_id,resolver_node_id) VALUES($1,$2,'earlier','earlier.internal',$3,$4)`, second, org, site, gateway)
	other := w
	other.ResourceID = second
	other.Hostname = "earlier.internal"
	if err := NewPostgresStore(pool).Publish(ctx, other, Generation{TTL: 40 * time.Second, ResolvedAt: now, Addresses: []netip.Addr{addr("10.2.3.5")}}); err != nil {
		t.Fatal(err)
	}
	if early, err := store.DueForRefresh(ctx, now.Add(10*time.Second), 10, 50*time.Second); err != nil || len(early) != 2 || early[0].ResourceID != second || early[1].ResourceID != resource {
		t.Fatalf("expiry ordering lost: %v %v", early, err)
	}
	other.ExpectedGeneration = 1
	if err := NewPostgresStore(pool).Withdraw(ctx, other, WithdrawalTimeout, now); err != nil {
		t.Fatal(err)
	}
	exec(`UPDATE fqdn_resources SET resolver_site_id=NULL,resolver_node_id=NULL WHERE id=$1 AND org_id=$2`, second, org)
	var active, answers int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM fqdn_resource_answer_generations WHERE resource_id=$1 AND state='active'`, resource).Scan(&active); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM fqdn_resource_generation_answers a JOIN fqdn_resource_answer_generations g ON g.id=a.generation_id WHERE g.resource_id=$1 AND g.state='active'`, resource).Scan(&answers); err != nil {
		t.Fatal(err)
	}
	if active != 1 || answers != 2 {
		t.Fatalf("active=%d answers=%d", active, answers)
	}
	var persistedConfig, persistedProfile uuid.UUID
	var persistedSuffix string
	if err := pool.QueryRow(ctx, `SELECT resolver_config_id,resolver_profile_id,resolver_match_suffix FROM fqdn_resource_answer_generations WHERE resource_id=$1 AND state='active'`, resource).Scan(&persistedConfig, &persistedProfile, &persistedSuffix); err != nil || persistedConfig != config || persistedProfile != profile || persistedSuffix != "internal" {
		t.Fatalf("active generation provenance config=%s profile=%s suffix=%q err=%v", persistedConfig, persistedProfile, persistedSuffix, err)
	}
	// Lane 3 receives only this durable active snapshot: it is scoped to the
	// owning organization, carries the selected Site/Gateway authority, and
	// never consults last-good or pending lifecycle state.
	projection, err := store.ActiveGenerations(ctx, org)
	if err != nil {
		t.Fatal(err)
	}
	if len(projection) != 1 {
		t.Fatalf("active projection count=%d want 1", len(projection))
	}
	got := projection[0]
	if got.ResourceID != resource || got.Sequence != 1 || got.Context.ResolverID != site.String() || got.Context.GatewayID != gateway.String() || len(got.Addresses) != 2 || got.Addresses[0] != addr("10.2.3.4") || got.Addresses[1] != addr("fd00::4") {
		t.Fatalf("unexpected active projection: %#v", got)
	}
	if got.ResolverConfig.ProfileID != profile.String() || got.ResolverConfig.MatchedSuffix != "internal" || len(got.ResolverConfig.Endpoints) != 1 || got.ResolverConfig.Endpoints[0].Address != addr("10.53.0.53") {
		t.Fatalf("active projection mixed resolver profiles or compatibility endpoints: %#v", got.ResolverConfig)
	}
	// The IPsec compiler must read its already-locked transaction rather than
	// borrowing the pool's committed generation after an in-transaction edit.
	t.Run("transaction-selected-current-generation", func(t *testing.T) {
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		if _, err := tx.Exec(ctx, `UPDATE fqdn_resolver_context_profiles SET name='tx-only-profile' WHERE id=$1`, profile); err != nil {
			t.Fatal(err)
		}
		inside, err := ActiveGenerationsWithQuery(ctx, tx, org)
		if err != nil || len(inside) != 1 || inside[0].ResolverConfig.ProfileName != "tx-only-profile" {
			t.Fatalf("transaction snapshot not used: %+v %v", inside, err)
		}
		outside, err := store.ActiveGenerations(ctx, org)
		if err != nil || len(outside) != 1 || outside[0].ResolverConfig.ProfileName == "tx-only-profile" {
			t.Fatalf("uncommitted change leaked: %+v %v", outside, err)
		}
		if _, err := tx.Exec(ctx, `UPDATE fqdn_resolver_context_configs SET state='retired',retired_at=now() WHERE id=$1`, config); err != nil {
			t.Fatal(err)
		}
		inside, err = ActiveGenerationsWithQuery(ctx, tx, org)
		if err != nil || len(inside) != 0 {
			t.Fatalf("retired transaction context compiled: %+v %v", inside, err)
		}
	})
	t.Run("hard-answer-expiry-and-future-refusal", func(t *testing.T) {
		for _, offset := range []time.Duration{-61 * time.Second, 60 * time.Second} {
			id := uuid.New()
			t.Cleanup(func() {
				if _, err := pool.Exec(ctx, `UPDATE fqdn_resources SET resolver_site_id=NULL,resolver_node_id=NULL WHERE id=$1 AND org_id=$2`, id, org); err != nil {
					t.Error(err)
				}
			})
			if _, err := pool.Exec(ctx, `INSERT INTO fqdn_resources(id,org_id,name,fqdn,resolver_site_id,resolver_node_id) VALUES($1,$2,$3,$4,$5,$6)`, id, org, "expiry-"+id.String(), "expiry-"+id.String()+".internal", site, gateway); err != nil {
				t.Fatal(err)
			}
			work := w
			work.ResourceID = id
			work.Hostname = "expiry-" + id.String() + ".internal"
			var observed time.Time
			if err := pool.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&observed); err != nil {
				t.Fatal(err)
			}
			if err := NewPostgresStore(pool).Publish(ctx, work, Generation{TTL: time.Minute, ResolvedAt: observed.Add(offset), Addresses: []netip.Addr{addr("10.2.3.4")}}); err != nil {
				t.Fatal(err)
			}
			rows, err := store.ActiveGenerations(ctx, org)
			if err != nil {
				t.Fatal(err)
			}
			for _, row := range rows {
				if row.ResourceID == id {
					t.Fatal("expired or future generation selected")
				}
			}
		}
	})

	if other, err := store.ActiveGenerations(ctx, uuid.New()); err != nil || len(other) != 0 {
		t.Fatalf("cross-org active projection leaked: rows=%#v err=%v", other, err)
	}
	// Selected-profile suffix provenance is part of the compiler boundary. A
	// stale/mismatched suffix must disappear rather than borrowing another
	// profile or falling back to the compatibility endpoint table. Published
	// generations are immutable, so make the active profile stop claiming the
	// stored suffix instead of corrupting the generation row for this proof.
	exec(`DELETE FROM fqdn_resolver_context_profile_suffixes WHERE profile_id=$1 AND suffix='internal'`, profile)
	if projection, err := store.ActiveGenerations(ctx, org); err != nil || len(projection) != 0 {
		t.Fatalf("mismatched selected-profile suffix must fail closed: rows=%#v err=%v", projection, err)
	}
	exec(`INSERT INTO fqdn_resolver_context_profile_suffixes(profile_id,config_id,org_id,suffix) VALUES($1,$2,$3,'internal')`, profile, config, org)
	// The stored suffix is provenance, not a permanent override. If the active
	// config later contains a more-specific matching profile, the old generation
	// is no longer the selected authority and must disappear immediately.
	exec(`INSERT INTO fqdn_resolver_context_profile_suffixes(profile_id,config_id,org_id,suffix) VALUES($1,$2,$3,'orders.internal')`, otherProfile, config, org)
	if projection, err := store.ActiveGenerations(ctx, org); err != nil || len(projection) != 0 {
		t.Fatalf("more-specific active profile must supersede stored provenance: rows=%#v err=%v", projection, err)
	}
	exec(`DELETE FROM fqdn_resolver_context_profile_suffixes WHERE profile_id=$1 AND suffix='orders.internal'`, otherProfile)
	// A selected context whose node is revoked is no longer compiler authority,
	// even if its config/generation rows still say active.
	exec(`UPDATE nodes SET status='revoked',revoked_at=now() WHERE id=$1`, gateway)
	if projection, err := store.ActiveGenerations(ctx, org); err != nil || len(projection) != 0 {
		t.Fatalf("revoked selected gateway must not project: rows=%#v err=%v", projection, err)
	}
	exec(`UPDATE nodes SET status='active',revoked_at=NULL WHERE id=$1`, gateway)
	if projection, err := store.ActiveGenerations(ctx, org); err != nil || len(projection) != 1 {
		t.Fatalf("restored exact selected context must project again: rows=%#v err=%v", projection, err)
	}
	// A resolver endpoint revision is a new authority, not a harmless display
	// edit. Its predecessor is excluded from compiler input immediately, before
	// a later refresh can publish answers observed by the new endpoint set.
	replacementConfig := uuid.New()
	replacementProfile := uuid.New()
	exec(`UPDATE fqdn_resolver_context_configs SET state='retired',retired_at=now() WHERE id=$1`, config)
	exec(`INSERT INTO fqdn_resolver_context_configs(id,org_id,site_id,gateway_id,version,state) VALUES($1,$2,$3,$4,2,'active')`, replacementConfig, org, site, gateway)
	exec(`INSERT INTO fqdn_resolver_context_endpoints(config_id,org_id,ordinal,address,port,transport) VALUES($1,$2,0,'10.53.0.54'::inet,53,'tcp')`, replacementConfig, org)
	exec(`INSERT INTO fqdn_resolver_context_profiles(id,config_id,org_id,ordinal,name,provider_hint) VALUES($1,$2,$3,0,'Private internal v2','azure')`, replacementProfile, replacementConfig, org)
	exec(`INSERT INTO fqdn_resolver_context_profile_suffixes(profile_id,config_id,org_id,suffix) VALUES($1,$2,$3,'internal')`, replacementProfile, replacementConfig, org)
	exec(`INSERT INTO fqdn_resolver_context_profile_endpoints(profile_id,org_id,ordinal,address,port,transport) VALUES($1,$2,0,'10.53.0.54'::inet,53,'tcp')`, replacementProfile, org)
	// FQDN-UX-1 D25: the predecessor keeps access for at most 60 s after the replacement (the replacement
	// still serves this hostname), so a profile save is not an access gap; past that it is excluded.
	if projection, err := store.ActiveGenerations(ctx, org); err != nil || len(projection) != 1 {
		t.Fatalf("replaced resolver config keeps access within the D25 bound: rows=%#v err=%v", projection, err)
	}
	exec(`UPDATE fqdn_resolver_context_configs SET retired_at=now()-interval '61 seconds' WHERE id=$1`, config)
	if projection, err := store.ActiveGenerations(ctx, org); err != nil || len(projection) != 0 {
		t.Fatalf("replaced resolver config must withdraw compiler projection after the D25 bound: rows=%#v err=%v", projection, err)
	}

	w.ExpectedGeneration = 1
	w.ResolverConfig = ResolverConfig{ID: replacementConfig.String(), Version: 2, ProfileID: replacementProfile.String(), ProfileName: "Private internal v2", ProfileProvider: "azure", MatchedSuffix: "internal", Endpoints: []ResolverEndpoint{{Address: addr("10.53.0.54"), Port: 53, Transport: "tcp"}}}
	if err := store.Withdraw(ctx, w, WithdrawalTimeout, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM fqdn_resource_answer_generations WHERE resource_id=$1 AND state='active'`, resource).Scan(&active); err != nil {
		t.Fatal(err)
	}
	var code string
	if err := pool.QueryRow(ctx, `SELECT failure_code FROM fqdn_resource_answer_generations WHERE resource_id=$1 ORDER BY generation DESC LIMIT 1`, resource).Scan(&code); err != nil {
		t.Fatal(err)
	}
	if active != 0 || code != string(WithdrawalTimeout) {
		t.Fatalf("withdrawal active=%d code=%q", active, code)
	}
	if projection, err := store.ActiveGenerations(ctx, org); err != nil || len(projection) != 0 {
		t.Fatalf("withdrawn generation must not project to compiler: rows=%#v err=%v", projection, err)
	}
	if hook.publish != 1 || hook.withdraw != 1 {
		t.Fatalf("after-commit calls publish=%d withdraw=%d", hook.publish, hook.withdraw)
	}
	// A withdrawn row is retryable, but it is not "no active row" every 15s.
	// The durable retry bound prevents a failed resolver from minting an
	// unbounded sequence of withdrawn generations.
	if due, err := store.DueForRefresh(ctx, now.Add(time.Minute), 10, time.Hour); err != nil || len(due) != 0 {
		t.Fatalf("active headroom advanced withdrawn retry clock: due=%v err=%v", due, err)
	}
	if due, err := store.Due(ctx, now.Add(time.Minute), 10); err != nil || len(due) != 0 {
		t.Fatalf("withdrawn resource retried before bound: due=%v err=%v", due, err)
	}
	if due, err := store.Due(ctx, now.Add(time.Minute+MinTTL), 10); err != nil || len(due) != 1 || due[0].ExpectedGeneration != 2 {
		t.Fatalf("withdrawn resource was not retried at bound: due=%v err=%v", due, err)
	}
	if err := store.Withdraw(ctx, Work{OrgID: org, ResourceID: resource, Context: Context{ResolverID: site.String(), GatewayID: gateway.String()}, ExpectedGeneration: 2}, WithdrawalInvalidAnswer, now.Add(2*time.Minute)); err == nil {
		t.Fatal("store accepted a non-D4 withdrawal cause")
	}
	if err := store.Publish(ctx, w, Generation{TTL: time.Minute, ResolvedAt: now, Addresses: []netip.Addr{addr("10.2.3.5")}}); err != ErrSuperseded {
		t.Fatalf("stale work must not overwrite typed withdrawal: %v", err)
	}
	// A context edit withdraws the old authority from compiler input immediately.
	// The resolver will publish a new generation only after it re-reads the new
	// selected pair; no old Site/Gateway snapshot may survive that handoff.
	site2, gateway2 := uuid.New(), uuid.New()
	exec(`INSERT INTO sites(id,org_id,name) VALUES($1,$2,'reselected')`, site2, org)
	exec(`INSERT INTO nodes(id,org_id,name,cert_serial,site_id) VALUES($1,$2,'gateway-reselected',$3,$4)`, gateway2, org, "scheduler-"+gateway2.String(), site2)
	exec(`UPDATE fqdn_resources SET resolver_site_id=$3,resolver_node_id=$4 WHERE id=$1 AND org_id=$2`, resource, org, site2, gateway2)
	if projection, err := store.ActiveGenerations(ctx, org); err != nil || len(projection) != 0 {
		t.Fatalf("context-mismatched active generation must not project: rows=%#v err=%v", projection, err)
	}
	t.Run("deadline-query-and-expiry-priority", func(t *testing.T) {
		freshStore := NewPostgresStore(pool)
		var dbNow time.Time
		if err := pool.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&dbNow); err != nil {
			t.Fatal(err)
		}
		first, urgent, draft := uuid.New(), uuid.New(), uuid.New()
		for _, r := range []struct {
			id   uuid.UUID
			name string
		}{{first, "first.internal"}, {urgent, "urgent.internal"}} {
			exec(`INSERT INTO fqdn_resources(id,org_id,name,fqdn,resolver_site_id,resolver_node_id) VALUES($1,$2,$3,$3,$4,$5)`, r.id, org, r.name, site, gateway)
		}
		exec(`INSERT INTO fqdn_resources(id,org_id,name,fqdn) VALUES($1,$2,'draft.internal','draft.internal')`, draft, org)
		for _, r := range []struct {
			id   uuid.UUID
			name string
			ttl  time.Duration
		}{{first, "first.internal", time.Minute}, {urgent, "urgent.internal", 30 * time.Second}} {
			next := w
			next.ResourceID = r.id
			next.Hostname = r.name
			next.ExpectedGeneration = 0
			if err := freshStore.Publish(ctx, next, Generation{TTL: r.ttl, ResolvedAt: dbNow, Addresses: []netip.Addr{addr("10.2.3.4")}}); err != nil {
				t.Fatal(err)
			}
		}
		deadline, err := freshStore.NextRefreshAt(ctx)
		if err != nil || !deadline.Equal(dbNow.Add(24*time.Second)) {
			t.Fatalf("next deadline=%v want%v err%v", deadline, dbNow.Add(24*time.Second), err)
		}
		due, err := freshStore.Due(ctx, dbNow.Add(time.Minute), 32)
		if err != nil || len(due) != 2 || due[0].ResourceID != urgent || due[1].ResourceID != first {
			t.Fatalf("expiry-priority due=%+v err%v", due, err)
		}

		for _, q := range []string{`UPDATE organizations SET fqdn_resources_enabled=false WHERE id=$1`, `UPDATE organizations SET deleted_at=clock_timestamp() WHERE id=$1`} {
			exec(q, org)
			at, err := freshStore.NextRefreshAt(ctx)
			if err != nil || !at.IsZero() {
				t.Fatalf("ineligible org deadline=%v err%v", at, err)
			}
			if rows, err := freshStore.Due(ctx, dbNow.Add(time.Minute), 32); err != nil || len(rows) != 0 {
				t.Fatalf("ineligible org due=%+v err%v", rows, err)
			}
			exec(`UPDATE organizations SET fqdn_resources_enabled=true,deleted_at=NULL WHERE id=$1`, org)
		}
		pending := uuid.New()
		exec(`INSERT INTO fqdn_resources(id,org_id,name,fqdn,resolver_site_id,resolver_node_id) VALUES($1,$2,'new.internal','new.internal',$3,$4)`, pending, org, site, gateway)
		var before, after time.Time
		if err := pool.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&before); err != nil {
			t.Fatal(err)
		}
		deadline, err = freshStore.NextRefreshAt(ctx)
		if err := pool.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&after); err != nil {
			t.Fatal(err)
		}
		if err != nil || deadline.Before(before) || deadline.After(after) {
			t.Fatalf("new selected work deadline must use database clock: %v range[%v,%v] err%v", deadline, before, after, err)
		}
	})

}
