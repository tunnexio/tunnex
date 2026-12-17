package sites

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tunnexio/tunnex/apps/api/internal/apierr"
)

// seedSF2 creates an org (pool 10.99.0.0/24), an actor and n gateways, cleaned up after the test.
func seedSF2(t *testing.T, pool *pgxpool.Pool, n int) (org, actor uuid.UUID, gateways []uuid.UUID) {
	t.Helper()
	ctx := context.Background()
	org, actor = uuid.New(), uuid.New()
	if _, e := pool.Exec(ctx, `INSERT INTO organizations (id,name,slug,pool_cidr) VALUES ($1,'S',$2,'10.99.0.0/24')`, org, "sf2-"+org.String()[:8]); e != nil {
		t.Fatalf("seed org: %v", e)
	}
	if _, e := pool.Exec(ctx, `INSERT INTO users (id,email) VALUES ($1,$2)`, actor, "a-"+actor.String()[:8]+"@ex.com"); e != nil {
		t.Fatalf("seed actor: %v", e)
	}
	for i := 0; i < n; i++ {
		id := uuid.New()
		if _, e := pool.Exec(ctx, `INSERT INTO nodes (id,org_id,name,cert_serial,enrolled_kind) VALUES ($1,$2,$3,$4,'gateway')`, id, org, "gw-"+id.String()[:6], "cs-"+id.String()[:8]); e != nil {
			t.Fatalf("seed node: %v", e)
		}
		gateways = append(gateways, id)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM organizations WHERE id=$1`, org)
		_, _ = pool.Exec(context.Background(), `DELETE FROM users WHERE id=$1`, actor)
	})
	return org, actor, gateways
}

func apiMessage(err error) string {
	var ae *apierr.Error
	if errors.As(err, &ae) {
		return ae.Message
	}
	return ""
}

// TestRouteLANRefusalLeavesNothing (SMOKE-FIX-2 D1, finding F24d) — a range that overlaps an existing
// network is refused and the call writes NOTHING: no site, the gateway stays unbound, no subnet row. The
// refusal is still audited (against the gateway), the message names the network in plain words, and a
// corrected retry creates exactly one network. Replaces TestRouteLANResumeRetrySafe, whose "the refused
// attempt persists its site" was the defect the founder saw.
func TestRouteLANRefusalLeavesNothing(t *testing.T) {
	pool := testPool(t)
	svc := NewService(pool)
	ctx := context.Background()
	org, actor, gws := seedSF2(t, pool, 2)
	existing, gw := gws[0], gws[1]

	if _, _, err := svc.RouteLAN(ctx, actor, org, existing, "Network B", netip.MustParsePrefix("10.30.0.0/24")); err != nil {
		t.Fatalf("seed Network B: %v", err)
	}
	_, _, err := svc.RouteLAN(ctx, actor, org, gw, "Branch office", netip.MustParsePrefix("10.30.0.0/24"))
	if !hasCode(err, "subnet_not_disjoint") {
		t.Fatalf("overlap must be refused subnet_not_disjoint, got %v", err)
	}
	msg := apiMessage(err)
	if !strings.Contains(msg, "Network B") || strings.Contains(msg, "site_subnet") || strings.Contains(msg, "roadmap") {
		t.Fatalf("refusal must name the network in plain words, got %q", msg)
	}
	var sites int
	_ = pool.QueryRow(ctx, `SELECT count(*) FROM sites WHERE org_id=$1 AND name='Branch office'`, org).Scan(&sites)
	if sites != 0 {
		t.Fatalf("a refused create must leave no site, got %d", sites)
	}
	var bound pgtype.UUID
	if e := pool.QueryRow(ctx, `SELECT site_id FROM nodes WHERE id=$1`, gw).Scan(&bound); e != nil {
		t.Fatalf("read binding: %v", e)
	}
	if bound.Valid {
		t.Fatalf("a refused create must leave the gateway unbound, bound to %x", bound.Bytes)
	}
	var subs int
	_ = pool.QueryRow(ctx, `SELECT count(*) FROM site_subnets ss JOIN sites s ON s.id=ss.site_id WHERE s.org_id=$1`, org).Scan(&subs)
	if subs != 1 {
		t.Fatalf("only Network B's range may exist, got %d rows", subs)
	}
	var created, refused int
	_ = pool.QueryRow(ctx, `SELECT count(*) FROM audit_logs WHERE org_id=$1 AND action='site.created'`, org).Scan(&created)
	_ = pool.QueryRow(ctx, `SELECT count(*) FROM audit_logs WHERE org_id=$1 AND action='site.subnet_approval_refused' AND target_type='node' AND target_id=$2`, org, gw.String()).Scan(&refused)
	if created != 1 || refused != 1 {
		t.Fatalf("audit: want 1 site.created (Network B only) and 1 refusal on the gateway, got %d and %d", created, refused)
	}

	site, sub, err := svc.RouteLAN(ctx, actor, org, gw, "Branch office", netip.MustParsePrefix("10.31.0.0/24"))
	if err != nil {
		t.Fatalf("corrected retry: %v", err)
	}
	if site.Name != "Branch office" || sub.Cidr.String() != "10.31.0.0/24" {
		t.Fatalf("retry created %q %s", site.Name, sub.Cidr)
	}
	_ = pool.QueryRow(ctx, `SELECT count(*) FROM sites WHERE org_id=$1`, org).Scan(&sites)
	if sites != 2 {
		t.Fatalf("want exactly two networks after the retry, got %d", sites)
	}
}

// TestRouteLANRefusalOnResumeKeepsSite (SMOKE-FIX-2 D1) — a gateway already in a network that is refused a
// second range keeps its network and every pending range exactly as they were; no row is added.
func TestRouteLANRefusalOnResumeKeepsSite(t *testing.T) {
	pool := testPool(t)
	svc := NewService(pool)
	ctx := context.Background()
	org, actor, gws := seedSF2(t, pool, 1)
	gw := gws[0]

	site, _, err := svc.RouteLAN(ctx, actor, org, gw, "hq", netip.MustParsePrefix("10.40.0.0/24"))
	if err != nil {
		t.Fatalf("seed: %v", err)
	}
	pend, err := svc.AddSubnet(ctx, actor, org, site.ID, netip.MustParsePrefix("10.41.0.0/24"))
	if err != nil {
		t.Fatalf("pending: %v", err)
	}
	// The device pool collides.
	if _, _, err := svc.RouteLAN(ctx, actor, org, gw, "", netip.MustParsePrefix("10.99.0.0/25")); !hasCode(err, "subnet_not_disjoint") {
		t.Fatalf("pool overlap must be refused, got %v", err)
	} else if msg := apiMessage(err); !strings.Contains(msg, "connected devices") {
		t.Fatalf("pool refusal must say what owns the range, got %q", msg)
	}
	var n int
	_ = pool.QueryRow(ctx, `SELECT count(*) FROM site_subnets WHERE site_id=$1`, site.ID).Scan(&n)
	if n != 2 {
		t.Fatalf("the refused resume must add no row and remove none, got %d rows", n)
	}
	var st string
	_ = pool.QueryRow(ctx, `SELECT status FROM site_subnets WHERE id=$1`, pend.ID).Scan(&st)
	if st != "pending" {
		t.Fatalf("the existing pending range must stay pending, got %q", st)
	}
	var refused int
	_ = pool.QueryRow(ctx, `SELECT count(*) FROM audit_logs WHERE org_id=$1 AND action='site.subnet_approval_refused' AND target_type='site' AND target_id=$2`, org, site.ID.String()).Scan(&refused)
	if refused != 1 {
		t.Fatalf("the resume refusal must be audited on the network, got %d", refused)
	}
}

// TestCheckRouteLANRange (SMOKE-FIX-2 D2/D3) — the read-only step-2 check runs the same validator and says
// what a range collides with, without writing anything.
func TestCheckRouteLANRange(t *testing.T) {
	pool := testPool(t)
	svc := NewService(pool)
	ctx := context.Background()
	org, actor, gws := seedSF2(t, pool, 2)
	existing, gw := gws[0], gws[1]
	netB, _, err := svc.RouteLAN(ctx, actor, org, existing, "Network B", netip.MustParsePrefix("10.30.0.0/24"))
	if err != nil {
		t.Fatalf("seed: %v", err)
	}
	var auditBefore int
	_ = pool.QueryRow(ctx, `SELECT count(*) FROM audit_logs WHERE org_id=$1`, org).Scan(&auditBefore)

	check := func(node *uuid.UUID, cidr string) RangeCheck {
		t.Helper()
		res, err := svc.CheckRange(ctx, org, node, netip.MustParsePrefix(cidr))
		if err != nil {
			t.Fatalf("CheckRange(%s): %v", cidr, err)
		}
		return res
	}
	if res := check(&gw, "10.31.0.0/24"); !res.OK {
		t.Fatalf("a free range must be ok, got %+v", res)
	}
	same := check(&gw, "10.30.0.0/24")
	if same.OK || same.Code != "subnet_not_disjoint" || same.Conflict == nil || !same.Conflict.SameRange ||
		same.Conflict.NetworkID != netB.ID || same.Conflict.NetworkName != "Network B" || same.Conflict.Kind != "network" {
		t.Fatalf("exact range must name Network B with same_range, got %+v / %+v", same, same.Conflict)
	}
	if !strings.Contains(same.Message, "Network B") || strings.Contains(same.Message, "site_subnet") {
		t.Fatalf("plain message expected, got %q", same.Message)
	}
	partial := check(nil, "10.30.0.0/16")
	if partial.OK || partial.Conflict == nil || partial.Conflict.SameRange || partial.Conflict.NetworkName != "Network B" {
		t.Fatalf("partial overlap must name Network B without same_range, got %+v", partial)
	}
	if res := check(nil, "10.99.0.0/24"); res.OK || res.Conflict == nil || res.Conflict.Kind != "device_addresses" {
		t.Fatalf("pool overlap must be kind device_addresses, got %+v", res)
	}
	if res := check(nil, "8.8.8.0/24"); res.OK || res.Conflict != nil || res.Code == "" || res.Message == "" {
		t.Fatalf("a public range must be refused by admissibility, got %+v", res)
	}
	// Network B's own gateway asking for its own range: creating would be a no-op resume.
	if res := check(&existing, "10.30.0.0/24"); !res.OK {
		t.Fatalf("own exact range must be ok for the network's gateway, got %+v", res)
	}
	if _, err := svc.CheckRange(ctx, org, ptrUUID(uuid.New()), netip.MustParsePrefix("10.50.0.0/24")); !hasCode(err, "node_or_site_not_found") {
		t.Fatalf("unknown gateway must be 404, got %v", err)
	}
	var auditAfter int
	_ = pool.QueryRow(ctx, `SELECT count(*) FROM audit_logs WHERE org_id=$1`, org).Scan(&auditAfter)
	if auditAfter != auditBefore {
		t.Fatalf("the check must write nothing, audit rows %d -> %d", auditBefore, auditAfter)
	}
}

// TestApproveRefusalIsPlain (SMOKE-FIX-2 D5) — the Ranges tab approve path returns the plain sentence.
func TestApproveRefusalIsPlain(t *testing.T) {
	pool := testPool(t)
	svc := NewService(pool)
	ctx := context.Background()
	org, actor, gws := seedSF2(t, pool, 1)
	if _, _, err := svc.RouteLAN(ctx, actor, org, gws[0], "Network B", netip.MustParsePrefix("10.30.0.0/24")); err != nil {
		t.Fatalf("seed: %v", err)
	}
	other, err := svc.RegisterSite(ctx, actor, org, "Branch office")
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	sub, err := svc.AddSubnet(ctx, actor, org, other.ID, netip.MustParsePrefix("10.30.0.128/25"))
	if err != nil {
		t.Fatalf("advertise: %v", err)
	}
	err = svc.ApproveSubnet(ctx, actor, org, sub.ID)
	if !hasCode(err, "subnet_not_disjoint") {
		t.Fatalf("want subnet_not_disjoint, got %v", err)
	}
	want := "10.30.0.128/25 overlaps 10.30.0.0/24, the range of the network Network B. Choose a range that does not overlap, or change the range of Network B first."
	if msg := apiMessage(err); msg != want {
		t.Fatalf("message = %q, want %q", msg, want)
	}
}

func ptrUUID(u uuid.UUID) *uuid.UUID { return &u }
