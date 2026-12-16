package sites

import (
	"context"
	"errors"
	"net/netip"
	"sort"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/tunnexio/tunnex/apps/api/db/sqlc"
	"github.com/tunnexio/tunnex/apps/api/internal/apierr"
	"github.com/tunnexio/tunnex/apps/api/internal/k8sapiaccess"
	"github.com/tunnexio/tunnex/apps/api/internal/subnetguard"
	"github.com/tunnexio/tunnex/apps/api/internal/subnetsrc"
)

// ListRoutedRanges returns the org's DECLARED routed LAN ranges for split-tunnel device AllowedIPs
// (S8.5) — the org's APPROVED site subnets (D1: a routed range IS an approved site subnet, so PENDING
// subnets never appear — routing-before-approval is the inverse of the routed≠permitted thesis).
// RANGES ONLY: no keys, no endpoints, no pool, no policy — so the client's never-re-fetch IDENTITY
// invariant survives (routes were never identity). Canonical (masked prefix) + sorted + deduped so the
// client's churn-free merge (2c) can byte-compare + two calls return an identical body. Empty is a
// first-class answer: a no-ranges org returns [].
func (s *Service) ListRoutedRanges(ctx context.Context, orgID uuid.UUID) ([]string, error) {
	subs, err := s.q.ListSiteSubnetsForOrg(ctx, orgID) // approved-only (the query filters status='approved')
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(subs))
	for _, ss := range subs {
		c := ss.Cidr.Masked().String() // canonical masked form (deterministic)
		if !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	// S10.3 fork-1: the org's K8s VIP ranges join the device's routed set — the CLIENT half of the exposed-
	// Service feature. A synthetic VIP range is just another CIDR class in AllowedIPs: routing it delivers
	// both the Service VIPs (DNAT'd at the gateway) AND the reserved DNS VIP (a /32 inside the range). Without
	// this the gateway DNATs a VIP no client ever routes to it (the producer-without-consumer gap fork-1
	// closed). Empty for a non-cluster org → the routed set is byte-identical (the zero-config golden).
	vipRanges, err := s.q.ListVIPRangesForOrg(ctx, orgID)
	if err != nil {
		return nil, err
	}
	for _, vr := range vipRanges {
		if p, e := netip.ParsePrefix(vr); e == nil {
			c := p.Masked().String()
			if !seen[c] {
				seen[c] = true
				out = append(out, c)
			}
		}
	}
	sort.Strings(out)
	return out, nil
}

// ListRoutedForwards returns the DNS forwards REACHABLE by a split-tunnel device given its routed ranges
// (S8.5 Slice 3, D4). GATED: a forward is included ONLY if its resolver_ip falls inside one of the passed
// `ranges` — a resolver the device cannot route to is a SERVFAIL generator wearing a feature's face, so it is
// never handed over (the DNS walk's split-horizon honesty, extended to the client tier). In practice the
// device routes ALL approved subnets (2c) and every forward's resolver lives in an approved subnet (S8.4
// dns_resolver_not_in_site_subnet), so the set is normally "all org forwards" — but the gate is computed by
// CONSTRUCTION, never assumed: a range the device does not route silently drops that range's forwards.
// `ranges` are the canonical CIDRs already produced by ListRoutedRanges (no re-query, no drift between the
// two halves of the one poll). Domain-deduped + sorted so the client's churn-free compare (2c) byte-matches.
func (s *Service) ListRoutedForwards(ctx context.Context, orgID uuid.UUID, ranges []string) ([]DNSForward, error) {
	prefixes := make([]netip.Prefix, 0, len(ranges))
	for _, r := range ranges {
		if p, err := netip.ParsePrefix(r); err == nil {
			prefixes = append(prefixes, p)
		}
	}
	rows, err := s.q.ListSitesByOrg(ctx, orgID)
	if err != nil {
		return nil, err
	}
	out := make([]DNSForward, 0)
	seen := map[string]bool{}
	for _, site := range rows {
		for _, fwd := range decodeDNS(site.DnsForwarding) {
			ip, err := netip.ParseAddr(fwd.ResolverIP)
			if err != nil {
				continue
			}
			reachable := false
			for _, p := range prefixes {
				if p.Contains(ip) {
					reachable = true
					break
				}
			}
			if !reachable {
				continue // GATE: a resolver the device cannot route to is never handed over
			}
			nd, ok := NormalizeDomain(fwd.Domain)
			if !ok {
				continue
			}
			if seen[nd] {
				continue
			}
			seen[nd] = true
			out = append(out, DNSForward{Domain: nd, ResolverIP: ip.String()})
		}
	}
	// S10.3 fork-1: the K8s cluster-zone → reserved-DNS-VIP resolver mapping rides THIS SAME channel (one
	// delivery path, one cadence, one fail-static impl — no third client channel, the D-WFA-6 principle). A
	// client resolves <service>.<namespace>.svc.<cluster>.<zone> by sending the query to the cluster's DNS VIP,
	// which the gateway answers (H1). The SAME reachability gate applies: the DNS VIP must fall inside a routed
	// range — it does, because ListRoutedRanges now returns the VIP range that contains it (computed by
	// construction, never assumed).
	// L2: only zones the gateway ACTUALLY answers — a cluster with >=1 LIVE exposed Service. This is the SAME
	// live-service set the agent's K8sDNSZones is built from, so the client resolver and the gateway's answer
	// set agree by construction (never install a client resolver for a zone the gateway would REFUSE because no
	// Service is exposed yet — the consumer-without-producer inverse of this epic's earlier findings).
	czones, err := s.q.ListK8sServedZonesForOrg(ctx, orgID)
	if err != nil {
		return nil, err
	}
	// K8N-3: a cluster whose API access is on is served too, even with no Service exposed: the API's name
	// lives in the cluster's zone and its gateway answers for it. A zone already listed is not repeated.
	apiZones, err := k8sapiaccess.ServedZones(ctx, s.q, orgID)
	if err != nil {
		return nil, err
	}
	for _, apiZone := range apiZones {
		listed := false
		for _, z := range czones {
			if z.Name == apiZone.Name && z.DnsZone == apiZone.DnsZone {
				listed = true
				break
			}
		}
		if !listed {
			czones = append(czones, sqlc.ListK8sServedZonesForOrgRow{Name: apiZone.Name, DnsZone: apiZone.DnsZone, DnsVip: apiZone.DnsVip})
		}
	}
	for _, z := range czones {
		if z.DnsVip == "" {
			continue // no reserved DNS VIP (older cluster row) → no resolver to hand over
		}
		ip, err := netip.ParseAddr(z.DnsVip)
		if err != nil {
			continue
		}
		reachable := false
		for _, p := range prefixes {
			if p.Contains(ip) {
				reachable = true
				break
			}
		}
		if !reachable {
			continue // GATE: a DNS VIP the device does not route to is never handed over
		}
		nd, ok := NormalizeDomain(z.Name + "." + z.DnsZone)
		if !ok || seen[nd] {
			continue
		}
		seen[nd] = true
		out = append(out, DNSForward{Domain: nd, ResolverIP: ip.String()})
	}
	// FQDN resolver profiles are intentionally absent here. They are policy
	// intent, not organization-wide DNS inventory, and are projected per-device
	// by the HTTP policy seam only after active ownership is validated.
	return MergeResolverForwardsFailClosed(out), nil
}

// RouteLAN is the S8.5 D1 ONE-SCREEN affordance's backend: it routes a LAN CIDR through a gateway in a
// single call by COMPOSING the same four steps as the long path — register site → bind gateway →
// advertise → approve — through the SAME tx-bound helpers RegisterSite/BindNode/AddSubnet/ApproveSubnet
// use, so the DB state AND the audit trail (the four constituent events, never a composite) are
// BYTE-IDENTICAL to an admin performing the four steps by hand.
//
// SMOKE-FIX-2 D1: ALL OR NOTHING. The four steps run in ONE transaction. Before, each step committed on
// its own and a disjointness refusal left a site, a bound gateway and a pending range behind (the S8.5 #2
// "resume target"): the operator saw an error AND a network they never created. Now a refusal rolls the
// whole call back, the refusal is audited outside the tx (it must survive), and the typed
// `subnet_not_disjoint` is returned with a plain sentence naming the network that owns the range.
//
// A gateway already in a network RESUMES that network: the existing site and every pending range on it
// are left exactly as they are (RouteLAN never deletes existing state); a same-CIDR resume reuses the
// existing row. name is optional: blank derives a sensible default from the CIDR.
func (s *Service) RouteLAN(ctx context.Context, actor, orgID, nodeID uuid.UUID, name string, cidr netip.Prefix) (sqlc.Site, sqlc.SiteSubnet, error) {
	// SSI-1: an inadmissible range is refused before ANY row is written.
	if err := admissibleRange(cidr); err != nil {
		return sqlc.Site{}, sqlc.SiteSubnet{}, err
	}
	if err := s.requireGatewayCarrier(ctx, orgID, nodeID); err != nil {
		return sqlc.Site{}, sqlc.SiteSubnet{}, err
	}
	if name == "" {
		name = "LAN " + cidr.Masked().String()
	}
	var (
		site    sqlc.Site
		sub     sqlc.SiteSubnet
		resumed bool
		refusal *subnetguard.Overlap
	)
	err := s.withTx(ctx, func(q *sqlc.Queries) error {
		// The same advisory locks, in the same order, as ApproveSubnet: taken FIRST so the whole composite
		// is serialized against every other range-writing seam, and no new lock order exists.
		if e := q.LockDeviceKey(ctx, orgID.String()); e != nil {
			return e
		}
		if _, e := q.LockProviderRangeOrganization(ctx, orgID); e != nil {
			return e
		}
		cur, e := q.GetNodeSiteBinding(ctx, sqlc.GetNodeSiteBindingParams{ID: nodeID, OrgID: orgID})
		if e == pgx.ErrNoRows {
			return apierr.NotFound("node_or_site_not_found", "no such node in this organization")
		}
		if e != nil {
			return e
		}
		if cur.Valid {
			resumed = true
			site, e = q.GetSite(ctx, sqlc.GetSiteParams{ID: cur.Bytes, OrgID: orgID})
			if e != nil {
				return apierr.NotFound("site_not_found", "no such site in this organization")
			}
		} else {
			if site, e = s.registerSiteTx(ctx, q, actor, orgID, name); e != nil {
				return e
			}
			changed, e := s.bindNode(ctx, q, orgID, site.ID, nodeID)
			if e != nil {
				return e
			}
			if changed {
				if e := s.auditSite(ctx, q, orgID, actor, site.ID, "site.gateway_bound", map[string]any{"node_id": nodeID.String()}); e != nil {
					return e
				}
			}
		}
		// Advertise. A same-CIDR resume reuses the existing row; the read comes BEFORE the insert because a
		// unique violation inside this single tx would abort it.
		existing, e := q.ListSiteSubnets(ctx, site.ID)
		if e != nil {
			return e
		}
		found := false
		for _, ss := range existing {
			if ss.Cidr.Masked() == cidr.Masked() {
				sub, found = ss, true
				break
			}
		}
		if !found {
			if sub, e = s.addSubnetTx(ctx, q, actor, orgID, site.ID, cidr); e != nil {
				return e
			}
		}
		ov, bad, e := s.approveSubnetTx(ctx, q, actor, orgID, sub.ID, sub.Cidr, sub.Status)
		if e != nil {
			return e
		}
		if bad != nil {
			return bad // unreachable after the gate above; still rolls back, never half-commits
		}
		if ov != nil {
			refusal = ov
			return errRouteRefused // roll back EVERYTHING this call wrote
		}
		return nil
	})
	if refusal != nil {
		// The refusal is audited outside the rolled-back tx, against a target that still exists: the
		// gateway's existing network on resume, otherwise the gateway itself (no site was kept).
		meta := map[string]any{"cidr": cidr.Masked().String(), "overlap_class": string(refusal.Class), "overlaps": refusal.With.String(), "network_name": name}
		if resumed {
			meta["network_name"] = site.Name
			_ = s.auditSite(ctx, s.q, orgID, actor, site.ID, "site.subnet_approval_refused", meta)
		} else {
			_ = s.auditTarget(ctx, s.q, orgID, actor, "node", nodeID.String(), "site.subnet_approval_refused", meta)
		}
		_, owner := s.rangeOwner(ctx, orgID, *refusal)
		return sqlc.Site{}, sqlc.SiteSubnet{}, overlapRefusal(cidr, *refusal, owner)
	}
	if err != nil {
		return sqlc.Site{}, sqlc.SiteSubnet{}, subnetsrc.ProviderConflict(err)
	}
	return site, sub, nil
}

// errRouteRefused is RouteLAN's internal rollback signal for a disjointness refusal; it never leaves the
// package (the caller receives the typed subnet_not_disjoint instead).
var errRouteRefused = errors.New("route refused by the disjointness validator")

// RangeConflict is what a candidate range collided with, for the console's step-2 check (SMOKE-FIX-2 D2).
type RangeConflict struct {
	// Kind: network | device_addresses | kubernetes | cloud_vpn | reserved | unknown.
	Kind        string
	Range       string
	NetworkID   uuid.UUID // set when Kind is network and the owner was resolved
	NetworkName string
	// SameRange: the candidate IS the network's range (not a partial overlap) — the console then offers
	// to add the gateway to that network instead of creating a second one.
	SameRange bool
}

// RangeCheck is the read-only answer to "may this range become a network's range?".
type RangeCheck struct {
	OK       bool
	Code     string
	Message  string
	Conflict *RangeConflict
}

// CheckRange answers, WITHOUT writing anything, whether RouteLAN would accept cidr for the gateway
// nodeID (optional). It is the SAME validator RouteLAN and ApproveSubnet run — admissibility, then
// subnetguard.Collect + Check over every range class — so the console never re-implements disjointness.
// A gateway already in a network that already has exactly this range approved is OK (creating would be a
// no-op resume). The answer is advisory: the create re-checks under the org locks and is atomic.
func (s *Service) CheckRange(ctx context.Context, orgID uuid.UUID, nodeID *uuid.UUID, cidr netip.Prefix) (RangeCheck, error) {
	if err := admissibleRange(cidr); err != nil {
		var ae *apierr.Error
		if errors.As(err, &ae) {
			return RangeCheck{Code: ae.Code, Message: ae.Message}, nil
		}
		return RangeCheck{}, err
	}
	var own uuid.UUID
	if nodeID != nil {
		cur, err := s.q.GetNodeSiteBinding(ctx, sqlc.GetNodeSiteBindingParams{ID: *nodeID, OrgID: orgID})
		if err == pgx.ErrNoRows {
			return RangeCheck{}, apierr.NotFound("node_or_site_not_found", "no such node in this organization")
		}
		if err != nil {
			return RangeCheck{}, err
		}
		if cur.Valid {
			own = cur.Bytes
		}
	}
	if own != uuid.Nil {
		subs, err := s.q.ListSiteSubnets(ctx, own)
		if err != nil {
			return RangeCheck{}, err
		}
		for _, ss := range subs {
			if ss.Status == "approved" && ss.Cidr.Masked() == cidr.Masked() {
				return RangeCheck{OK: true}, nil
			}
		}
	}
	ranges, err := subnetguard.Collect(ctx, subnetsrc.Source{Q: s.q}, orgID)
	if err != nil {
		return RangeCheck{}, err
	}
	ov, ok := subnetguard.Check(cidr, ranges)
	if ok {
		return RangeCheck{OK: true}, nil
	}
	ownerID, owner := s.rangeOwner(ctx, orgID, ov)
	conflict := &RangeConflict{Kind: rangeKind(ov.Class), NetworkID: ownerID, NetworkName: owner}
	if ov.With.IsValid() {
		conflict.Range = ov.With.Masked().String()
	}
	conflict.SameRange = ov.Class == subnetguard.ClassSiteSubnet && ov.With.Masked() == cidr.Masked()
	msg := "This range could not be checked."
	var ae *apierr.Error
	if errors.As(overlapRefusal(cidr, ov, owner), &ae) {
		msg = ae.Message
	}
	return RangeCheck{Code: "subnet_not_disjoint", Message: msg, Conflict: conflict}, nil
}

func rangeKind(c subnetguard.OverlapClass) string {
	switch c {
	case subnetguard.ClassSiteSubnet:
		return "network"
	case subnetguard.ClassPool:
		return "device_addresses"
	case subnetguard.ClassVIPRange:
		return "kubernetes"
	case subnetguard.ClassIPsecRemote, subnetguard.ClassIPsecInside, subnetguard.ClassIPsecUnderlay:
		return "cloud_vpn"
	case subnetguard.ClassReserved:
		return "reserved"
	default:
		return "unknown"
	}
}
