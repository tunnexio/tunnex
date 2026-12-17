package nodes

import (
	"crypto/rand"
	"encoding/base64"
	"math/big"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/tunnexio/tunnex/apps/api/db/sqlc"
	"github.com/tunnexio/tunnex/apps/api/internal/testpostgres"
)

// FAILOVER-FIX-1 (docs/FAILOVER-FIX-1-decisions.md), smoke finding F29: a dead primary was never replaced
// because the controller judged its idle, living standby dead.

// D1: the key map names WITNESSES too. A spoke that is not a hub member is the usual witness, and SSI-12 D7
// looks the stalled witness up by key; a members-only map silently disabled D7 in the controller.
func TestGatewayKeysCoversWitnesses(t *testing.T) {
	hub, spoke := gw(1, "h:51820", "hub-key", pri(1), nil), gw(2, "", "spoke-key", nil, nil)
	keys := gatewayKeys([]sqlc.ListSiteGatewaysForOrgRow{hub, spoke})
	if keys[hub.ID] != "hub-key" || keys[spoke.ID] != "spoke-key" {
		t.Fatalf("every live gateway must be keyed, got %v", keys)
	}
}

// D1 at the pure seam, with the controller's own map: a spoke witness whose counter froze because the
// standby is the silent side of the keepalive pair must NOT make the standby stale.
func TestIdleStandbySilentSideIsFresh(t *testing.T) {
	now := time.Date(2026, 12, 17, 4, 20, 0, 0, time.UTC)
	primary := gw(1, "a:51820", "primary-key", pri(1), nil)
	standby := gw(2, "s:51820", "standby-key", pri(2), nil)
	branch := gw(3, "", "branch-key", nil, nil)
	gws := []sqlc.ListSiteGatewaysForOrgRow{primary, standby, branch}
	ts := func(ago time.Duration) pgtype.Timestamptz {
		return pgtype.Timestamptz{Time: now.Add(-ago), Valid: true}
	}
	rows := []sqlc.NodePeerStatus{
		// branch sends the keepalives, so its counter for the standby is frozen ...
		{NodeID: branch.ID, PublicKey: "standby-key", LastHandshakeAt: ts(100 * time.Second), UpdatedAt: now.Add(-5 * time.Second), RxAdvancedAt: ts(90 * time.Second), StalledReports: 3},
		// ... while the standby's own row shows branch's keepalives arriving.
		{NodeID: standby.ID, PublicKey: "branch-key", LastHandshakeAt: ts(100 * time.Second), UpdatedAt: now.Add(-5 * time.Second), RxAdvancedAt: ts(5 * time.Second), StalledReports: 0},
	}
	members := []uuid.UUID{primary.ID, standby.ID}
	live := deriveMemberLiveness(members, gatewayKeys(gws), rows, nil, now)
	if ml := live[standby.ID]; !ml.Observed || !ml.Fresh {
		t.Fatalf("a living idle standby must be fresh to the controller, got %+v", ml)
	}
}

// D3: a member's own row excuses a frozen witness counter only while the member is still reporting.
func TestSilentNotDeadNeedsACurrentMemberRow(t *testing.T) {
	now := time.Date(2026, 12, 17, 4, 20, 0, 0, time.UTC)
	hub, wit := idAt(1), idAt(2)
	keys := map[uuid.UUID]string{hub: "hub-key", wit: "witness-key"}
	ts := func(ago time.Duration) pgtype.Timestamptz {
		return pgtype.Timestamptz{Time: now.Add(-ago), Valid: true}
	}
	witnessStalled := sqlc.NodePeerStatus{NodeID: wit, PublicKey: "hub-key", LastHandshakeAt: ts(60 * time.Second), UpdatedAt: now.Add(-5 * time.Second), RxAdvancedAt: ts(90 * time.Second), StalledReports: 3}
	own := func(reportedAgo time.Duration) sqlc.NodePeerStatus {
		return sqlc.NodePeerStatus{NodeID: hub, PublicKey: "witness-key", LastHandshakeAt: ts(60 * time.Second), UpdatedAt: now.Add(-reportedAgo), RxAdvancedAt: ts(reportedAgo), StalledReports: 0}
	}
	if ml := deriveMemberLiveness([]uuid.UUID{hub}, keys, []sqlc.NodePeerStatus{witnessStalled, own(40 * time.Second)}, nil, now)[hub]; !ml.Fresh {
		t.Fatalf("a hub that reported 40s ago still excuses the frozen counter, got %+v", ml)
	}
	if ml := deriveMemberLiveness([]uuid.UUID{hub}, keys, []sqlc.NodePeerStatus{witnessStalled, own(70 * time.Second)}, nil, now)[hub]; ml.Fresh {
		t.Fatalf("a hub silent for 70s has stopped reporting; its old row must not excuse it, got %+v", ml)
	}
}

// D2: when every member is demoted, a member that answers again takes over after N fresh ticks, not M.
func TestFailoverRescueWhenAllDemoted(t *testing.T) {
	p, s := idAt(1), idAt(2)
	cfg := []uuid.UUID{p, s}
	t.Run("a fresh demoted standby rescues a dead demoted primary", func(t *testing.T) {
		fc := NewFailoverController()
		fc.seedDemoted([]uuid.UUID{s}) // the standby was passed over earlier
		var demoted []uuid.UUID
		for i := 0; i < failoverDemoteTicks; i++ {
			demoted = fc.Step(cfg, map[uuid.UUID]bool{p: false, s: true})
		}
		if active := deriveActive(cfg, demoted); active[0] != s {
			t.Fatalf("after %d ticks the answering standby must head the active order, got %v (demoted %v)", failoverDemoteTicks, active, demoted)
		}
	})
	t.Run("nobody answering changes nothing", func(t *testing.T) {
		fc := NewFailoverController()
		fc.seedDemoted([]uuid.UUID{p, s})
		var demoted []uuid.UUID
		for i := 0; i < 20; i++ {
			demoted = fc.Step(cfg, map[uuid.UUID]bool{p: false, s: false})
		}
		if !sameOrder(demoted, cfg) || deriveActive(cfg, demoted)[0] != p {
			t.Fatalf("with no fresh member the order must not move, got demoted %v", demoted)
		}
	})
	t.Run("the restore hold still applies while another member carries traffic", func(t *testing.T) {
		fc := NewFailoverController()
		fc.seedDemoted([]uuid.UUID{p}) // standby acting, configured primary recovering
		var demoted []uuid.UUID
		for i := 0; i < failoverRestoreTicks-1; i++ {
			demoted = fc.Step(cfg, map[uuid.UUID]bool{p: true, s: true})
		}
		if len(demoted) != 1 || demoted[0] != p {
			t.Fatalf("a recovering primary must wait the full hold while the standby is acting, got %v", demoted)
		}
		demoted = fc.Step(cfg, map[uuid.UUID]bool{p: true, s: true})
		if len(demoted) != 0 {
			t.Fatalf("after the hold the primary returns, got %v", demoted)
		}
	})
	t.Run("no observation never restores", func(t *testing.T) {
		fc := NewFailoverController()
		fc.seedDemoted([]uuid.UUID{p, s})
		var demoted []uuid.UUID
		for i := 0; i < 20; i++ {
			demoted = fc.Step(cfg, map[uuid.UUID]bool{}) // no witness, no ruling
		}
		if !sameOrder(demoted, cfg) {
			t.Fatalf("silence must not restore anyone, got %v", demoted)
		}
	})
}

// D2 safety: whatever the testimony, the active order has exactly one head drawn from the configured set,
// and a member nobody observes never changes state.
func TestFailoverSplitBrainImpossible(t *testing.T) {
	a, b, c := idAt(1), idAt(2), idAt(3)
	cfg := []uuid.UUID{a, b, c}
	fc := NewFailoverController()
	prevDemoted := map[uuid.UUID]bool{}
	for i := 0; i < 2000; i++ {
		fresh := map[uuid.UUID]bool{}
		for _, id := range cfg {
			n, _ := rand.Int(rand.Reader, big.NewInt(3))
			switch n.Int64() {
			case 0:
				fresh[id] = true
			case 1:
				fresh[id] = false
			} // 2: unobserved this tick
		}
		demoted := fc.Step(cfg, fresh)
		now := map[uuid.UUID]bool{}
		for _, id := range demoted {
			now[id] = true
		}
		for _, id := range cfg {
			if _, observed := fresh[id]; !observed && now[id] != prevDemoted[id] {
				t.Fatalf("tick %d: unobserved member %v changed state", i, id)
			}
		}
		active := deriveActive(cfg, demoted)
		if len(active) != len(cfg) {
			t.Fatalf("tick %d: the active order must hold every member exactly once, got %v", i, active)
		}
		seen := map[uuid.UUID]bool{}
		for _, id := range active {
			if seen[id] {
				t.Fatalf("tick %d: duplicate member in active order %v", i, active)
			}
			seen[id] = true
		}
		prevDemoted = now
	}
}

func wgTestKey(t *testing.T) string {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(b)
}

// D1 through the real controller (failoverOrg) with the F29 shape: two hub members in one network, one
// spoke witness in another. Fails on main: the controller demoted the idle standby.
func TestFailoverIdleStandbyStaysFresh(t *testing.T) {
	ctx, pool := testpostgres.New(t)
	org := uuid.New()
	if _, e := pool.Exec(ctx, "INSERT INTO organizations (id,name,slug,pool_cidr) VALUES ($1,'O',$2,'10.99.0.0/24')", org, "ff-"+org.String()[:8]); e != nil {
		t.Fatalf("seed org: %v", e)
	}
	siteA, siteB := uuid.New(), uuid.New()
	for _, s := range []uuid.UUID{siteA, siteB} {
		if _, e := pool.Exec(ctx, "INSERT INTO sites (id,org_id,name) VALUES ($1,$2,$3)", s, org, "s-"+s.String()[:6]); e != nil {
			t.Fatalf("seed site: %v", e)
		}
	}
	primary, standby, branch := uuid.New(), uuid.New(), uuid.New()
	kp, ks, kb := wgTestKey(t), wgTestKey(t), wgTestKey(t)
	mk := func(id uuid.UUID, name, key, endpoint string, site uuid.UUID, prio *int32) {
		if _, e := pool.Exec(ctx, "INSERT INTO nodes (id,org_id,name,cert_serial,site_id,wg_public_key,endpoint,hub_priority,last_seen_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,now())",
			id, org, name, "cs-"+id.String()[:8], site, key, endpoint, prio); e != nil {
			t.Fatalf("seed %s: %v", name, e)
		}
	}
	mk(primary, "gw-a", kp, "a:51820", siteA, pri(1))
	mk(standby, "gw-a-standby", ks, "s:51820", siteA, pri(2))
	mk(branch, "branch-gw", kb, "", siteB, nil)

	svc := NewService(pool, nil, nil)
	if _, e := svc.ReconcileHubSet(ctx, org); e != nil {
		t.Fatalf("reconcile: %v", e)
	}
	// row writes one reporter's view of one peer, every timestamp relative to the database clock. Delete then
	// insert: an UPDATE would have the set_updated_at trigger stamp updated_at = now().
	row := func(node uuid.UUID, peer string, handshakeAgo, updatedAgo, rxAgo time.Duration, stalled int) {
		if _, e := pool.Exec(ctx, "DELETE FROM node_peer_status WHERE node_id=$1 AND public_key=$2", node, peer); e != nil {
			t.Fatalf("clear peer status: %v", e)
		}
		if _, e := pool.Exec(ctx, `INSERT INTO node_peer_status (node_id,public_key,last_handshake_at,rx_bytes,tx_bytes,updated_at,rx_advanced_at,stalled_reports)
			VALUES ($1,$2,now()-make_interval(secs=>$3),1,1,now()-make_interval(secs=>$4),now()-make_interval(secs=>$5),$6)`,
			node, peer, handshakeAgo.Seconds(), updatedAgo.Seconds(), rxAgo.Seconds(), stalled); e != nil {
			t.Fatalf("seed peer status: %v", e)
		}
	}
	// Steady state, all alive. gw-a sends the keepalives to branch (branch's counter for gw-a moves);
	// branch sends them to the standby (branch's counter for the standby is frozen, the standby hears branch).
	row(branch, kp, 50*time.Second, 5*time.Second, 5*time.Second, 0)
	row(branch, ks, 100*time.Second, 5*time.Second, 90*time.Second, 3)
	row(standby, kb, 100*time.Second, 5*time.Second, 5*time.Second, 0)
	row(primary, kb, 50*time.Second, 5*time.Second, 70*time.Second, 3)
	for i := 0; i < 20; i++ {
		if e := svc.failoverOrg(ctx, org, time.Now()); e != nil {
			t.Fatalf("tick %d: %v", i, e)
		}
	}
	hs, _ := svc.GetHubSet(ctx, org)
	if len(hs.Demoted) != 0 {
		t.Fatalf("a living idle standby must never be demoted, got demoted %v", hs.Demoted)
	}
	view, err := svc.GetHubSetView(ctx, org)
	if err != nil {
		t.Fatalf("view: %v", err)
	}
	for _, m := range view.Members {
		if m.Liveness != "fresh" || m.Demoted {
			t.Fatalf("the tab must agree with the controller: %+v", m)
		}
	}

	// gw-a stops: branch's counter for gw-a freezes, gw-a's own row stops updating.
	row(branch, kp, 50*time.Second, 5*time.Second, 70*time.Second, 2)
	row(primary, kb, 50*time.Second, 70*time.Second, 70*time.Second, 0)
	for i := 0; i < failoverDemoteTicks; i++ {
		if e := svc.failoverOrg(ctx, org, time.Now()); e != nil {
			t.Fatalf("tick %d: %v", i, e)
		}
	}
	hs, _ = svc.GetHubSet(ctx, org)
	if act := hs.Active(); act[0] != standby {
		t.Fatalf("the answering standby must take over, got active %v demoted %v", act, hs.Demoted)
	}
	var cond string
	if e := pool.QueryRow(ctx, "SELECT metadata->>'condition' FROM audit_logs WHERE org_id=$1 AND action='hub_set.promotion'", org).Scan(&cond); e != nil || cond != "primary_stale" {
		t.Fatalf("the takeover must be audited as primary_stale, got %q (%v)", cond, e)
	}
	view, _ = svc.GetHubSetView(ctx, org)
	if view.Members[0].NodeID != standby || view.Members[1].NodeID != primary || !view.Members[1].Demoted {
		t.Fatalf("the served set must show the standby acting and gw-a passed over, got %+v", view.Members)
	}
}

// D6: passing over a STANDBY is not a primary change and says so.
func TestFailoverStandbyDemotionAuditCondition(t *testing.T) {
	ctx, pool := testpostgres.New(t)
	org := uuid.New()
	if _, e := pool.Exec(ctx, "INSERT INTO organizations (id,name,slug,pool_cidr) VALUES ($1,'O',$2,'10.99.0.0/24')", org, "fs-"+org.String()[:8]); e != nil {
		t.Fatalf("seed org: %v", e)
	}
	siteA, siteB := uuid.New(), uuid.New()
	for _, s := range []uuid.UUID{siteA, siteB} {
		if _, e := pool.Exec(ctx, "INSERT INTO sites (id,org_id,name) VALUES ($1,$2,$3)", s, org, "s-"+s.String()[:6]); e != nil {
			t.Fatalf("seed site: %v", e)
		}
	}
	primary, standby, branch := uuid.New(), uuid.New(), uuid.New()
	kp, ks, kb := wgTestKey(t), wgTestKey(t), wgTestKey(t)
	for _, n := range []struct {
		id      uuid.UUID
		key, ep string
		site    uuid.UUID
		prio    *int32
	}{{primary, kp, "a:51820", siteA, pri(1)}, {standby, ks, "s:51820", siteA, pri(2)}, {branch, kb, "", siteB, nil}} {
		if _, e := pool.Exec(ctx, "INSERT INTO nodes (id,org_id,name,cert_serial,site_id,wg_public_key,endpoint,hub_priority,last_seen_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,now())",
			n.id, org, "n-"+n.id.String()[:6], "cs-"+n.id.String()[:8], n.site, n.key, n.ep, n.prio); e != nil {
			t.Fatalf("seed node: %v", e)
		}
	}
	svc := NewService(pool, nil, nil)
	if _, e := svc.ReconcileHubSet(ctx, org); e != nil {
		t.Fatalf("reconcile: %v", e)
	}
	// The primary is alive by handshake; the standby's handshake is long gone (really dead).
	if _, e := pool.Exec(ctx, "INSERT INTO node_peer_status (node_id,public_key,last_handshake_at) VALUES ($1,$2,now()),($1,$3,now()-interval '10 minutes')", branch, kp, ks); e != nil {
		t.Fatalf("seed: %v", e)
	}
	for i := 0; i < failoverDemoteTicks; i++ {
		if e := svc.failoverOrg(ctx, org, time.Now()); e != nil {
			t.Fatalf("tick: %v", e)
		}
	}
	var cond, oldP, newP string
	if e := pool.QueryRow(ctx, "SELECT metadata->>'condition', metadata->>'old_primary', metadata->>'new_primary' FROM audit_logs WHERE org_id=$1 AND action='hub_set.promotion'", org).Scan(&cond, &oldP, &newP); e != nil {
		t.Fatalf("a demotion must be audited: %v", e)
	}
	if cond != "standby_stale" || oldP != primary.String() || newP != primary.String() {
		t.Fatalf("a passed-over standby is standby_stale with the primary unchanged, got %s %s→%s", cond, oldP, newP)
	}
}
