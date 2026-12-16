// Package sites is the S8.1 site/gateway model service (EPIC 8). A SITE is a first-class org
// ENTITY that OWNS a gateway node (D6) — replacing the node preserves the site's identity, subnets,
// and future advertisements. This layer is CORE (all editions, D11): the model + routing are
// plumbing like the IP allocator; Zero-Trust GOVERNANCE of site traffic (enforcing gates a site
// subnet) is the enterprise half, landing in Slice 3.
package sites

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tunnexio/tunnex/apps/api/db/sqlc"
	"github.com/tunnexio/tunnex/apps/api/internal/agentaccessguard"
	"github.com/tunnexio/tunnex/apps/api/internal/apierr"
	"github.com/tunnexio/tunnex/apps/api/internal/ipsecguard"
	"github.com/tunnexio/tunnex/apps/api/internal/pgerr"
	"github.com/tunnexio/tunnex/apps/api/internal/subnetguard"
	"github.com/tunnexio/tunnex/apps/api/internal/subnetsrc"
)

type Service struct {
	pool *pgxpool.Pool
	q    *sqlc.Queries
}

func NewService(pool *pgxpool.Pool) *Service { return &Service{pool: pool, q: sqlc.New(pool)} }

func (s *Service) withTx(ctx context.Context, fn func(*sqlc.Queries) error) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := fn(s.q.WithTx(tx)); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// auditTarget writes one append-only audit row for a given target type/id. It RETURNS its error (never
// swallows): swallowing an InsertAuditLog failure inside a tx poisons the tx and surfaces later as a
// mystery commit-rollback (the swallowed-audit law). audit() + auditSite() are thin target-typed wrappers.
func (s *Service) auditTarget(ctx context.Context, q *sqlc.Queries, orgID, actor uuid.UUID, targetType, targetID, action string, meta map[string]any) error {
	b, _ := json.Marshal(meta)
	_, err := q.InsertAuditLog(ctx, sqlc.InsertAuditLogParams{
		OrgID:       pgtype.UUID{Bytes: orgID, Valid: true},
		ActorUserID: pgtype.UUID{Bytes: actor, Valid: actor != uuid.Nil},
		Action:      action,
		TargetType:  strptr(targetType),
		TargetID:    strptr(targetID),
		Metadata:    b,
	})
	return err
}

// audit writes a site_subnet-targeted audit row (subnet advertisement/approval events).
func (s *Service) audit(ctx context.Context, q *sqlc.Queries, orgID, actor, subnetID uuid.UUID, action string, meta map[string]any) error {
	return s.auditTarget(ctx, q, orgID, actor, "site_subnet", subnetID.String(), action, meta)
}

func strptr(s string) *string { return &s }

// admissibleRange is the SSI-1 gate (finding F1): a site range must lie wholly inside private or shared
// address space. It is asked at EVERY seam that can introduce a range (advertise, the one-screen route,
// approve) and BEFORE any row is written, so a refused range leaves no site, binding or pending subnet
// behind. The disjointness validator cannot stand in for it: a public range is disjoint from everything
// an organization owns.
func admissibleRange(cidr netip.Prefix) error {
	refusal, ok := subnetguard.Admissible(cidr)
	if ok {
		return nil
	}
	blocks := ""
	for i, b := range subnetguard.RoutableBlocks() {
		if i > 0 {
			blocks += ", "
		}
		blocks += b.String()
	}
	switch refusal {
	case subnetguard.RefusalTooWide:
		return apierr.BadRequest(string(refusal), cidr.Masked().String()+" is wider than a private address block; a site range must lie inside one of "+blocks+".")
	case subnetguard.RefusalNotPrivate:
		return apierr.BadRequest(string(refusal), cidr.Masked().String()+" is not private address space; a site range must lie inside one of "+blocks+".")
	default:
		return apierr.BadRequest(string(refusal), "a site range must be an IPv4 CIDR inside one of "+blocks+".")
	}
}

// RegisterSite creates a site entity in the org. A duplicate name in the org is a 409. The creation is
// audited in the same transaction (SSI-5): a site is the anchor every route hangs from, and before this
// the audit log showed a range being approved on a site that had no recorded origin.
func (s *Service) RegisterSite(ctx context.Context, actor, orgID uuid.UUID, name string) (sqlc.Site, error) {
	var site sqlc.Site
	err := s.withTx(ctx, func(q *sqlc.Queries) error {
		var err error
		site, err = s.registerSiteTx(ctx, q, actor, orgID, name)
		return err
	})
	if err != nil {
		return sqlc.Site{}, err
	}
	return site, nil
}

// registerSiteTx is RegisterSite's body bound to the caller's transaction (SMOKE-FIX-2 D1: RouteLAN runs
// the same four steps in ONE transaction). A duplicate name is mapped here, because the caller's tx is
// aborted by the unique violation and must not continue.
func (s *Service) registerSiteTx(ctx context.Context, q *sqlc.Queries, actor, orgID uuid.UUID, name string) (sqlc.Site, error) {
	site, err := q.CreateSite(ctx, sqlc.CreateSiteParams{OrgID: orgID, Name: name})
	if pgerr.IsUnique(err) {
		return sqlc.Site{}, apierr.Conflict("site_name_taken", "a network with that name already exists in this organization")
	}
	if err != nil {
		return sqlc.Site{}, err
	}
	if err := s.auditSite(ctx, q, orgID, actor, site.ID, "site.created", map[string]any{"name": site.Name}); err != nil {
		return sqlc.Site{}, err
	}
	return site, nil
}

// ListSites returns the org's sites.
func (s *Service) ListSites(ctx context.Context, orgID uuid.UUID) ([]sqlc.Site, error) {
	return s.q.ListSitesByOrg(ctx, orgID)
}

// GetSite fetches one org-scoped site (404 when absent / cross-org).
func (s *Service) GetSite(ctx context.Context, orgID, siteID uuid.UUID) (sqlc.Site, error) {
	site, err := s.q.GetSite(ctx, sqlc.GetSiteParams{ID: siteID, OrgID: orgID})
	if err != nil {
		return sqlc.Site{}, apierr.NotFound("site_not_found", "no such site in this organization")
	}
	return site, nil
}

// AddSubnet attaches a routed subnet to a site (org-checked). Advertisement approval + pool
// disjointness are Slice 4 — this is the model. A duplicate (site, cidr) is a 409. The advertisement is
// audited in the same transaction (SSI-5).
func (s *Service) AddSubnet(ctx context.Context, actor, orgID, siteID uuid.UUID, cidr netip.Prefix) (sqlc.SiteSubnet, error) {
	if err := admissibleRange(cidr); err != nil {
		return sqlc.SiteSubnet{}, err
	}
	if _, err := s.GetSite(ctx, orgID, siteID); err != nil {
		return sqlc.SiteSubnet{}, err
	}
	var sub sqlc.SiteSubnet
	err := s.withTx(ctx, func(q *sqlc.Queries) error {
		var err error
		sub, err = s.addSubnetTx(ctx, q, actor, orgID, siteID, cidr)
		return err
	})
	if pgerr.IsUnique(err) {
		return sqlc.SiteSubnet{}, apierr.Conflict("subnet_exists", "that subnet is already on the site")
	}
	if err != nil {
		return sqlc.SiteSubnet{}, err
	}
	return sub, nil
}

// addSubnetTx is AddSubnet's insert + audit bound to the caller's transaction (SMOKE-FIX-2 D1).
func (s *Service) addSubnetTx(ctx context.Context, q *sqlc.Queries, actor, orgID, siteID uuid.UUID, cidr netip.Prefix) (sqlc.SiteSubnet, error) {
	sub, err := q.AddSiteSubnet(ctx, sqlc.AddSiteSubnetParams{SiteID: siteID, Cidr: cidr.Masked()})
	if err != nil {
		return sqlc.SiteSubnet{}, err
	}
	if err := s.audit(ctx, q, orgID, actor, sub.ID, "site.subnet_advertised", map[string]any{
		"cidr": sub.Cidr.String(), "site_id": siteID.String(),
	}); err != nil {
		return sqlc.SiteSubnet{}, err
	}
	return sub, nil
}

// ListSubnets returns a site's routed subnets (org-checked).
func (s *Service) ListSubnets(ctx context.Context, orgID, siteID uuid.UUID) ([]sqlc.SiteSubnet, error) {
	if _, err := s.GetSite(ctx, orgID, siteID); err != nil {
		return nil, err
	}
	return s.q.ListSiteSubnets(ctx, siteID)
}

// BindNode binds a gateway node to a site (single-node v1). Cross-org bind or unknown node -> 404;
// binding to an already-occupied site -> 409 (the single-node partial unique index). The node's
// bytes are copied into a pgtype.UUID because nodes.site_id is nullable.
//
// S8.5 #2: REFUSE to silently re-home a gateway already bound to ANOTHER site (`node_already_bound_to_site`)
// — an unconditional UPDATE would strand the prior site with no gateway (the RouteLAN retry orphan). A bind
// to the SAME site is an idempotent no-op (RouteLAN's resume path relies on it).
func (s *Service) BindNode(ctx context.Context, actor, orgID, siteID, nodeID uuid.UUID) error {
	if err := s.requireGatewayCarrier(ctx, orgID, nodeID); err != nil {
		return err
	}
	// SSI-5: the claim and its audit row commit together. An idempotent re-bind to the same site changes
	// nothing and is not audited, so the log holds one row per real binding.
	return s.withTx(ctx, func(q *sqlc.Queries) error {
		changed, err := s.bindNode(ctx, q, orgID, siteID, nodeID)
		if err != nil || !changed {
			return err
		}
		return s.auditSite(ctx, q, orgID, actor, siteID, "site.gateway_bound", map[string]any{"node_id": nodeID.String()})
	})
}

// bindNode is BindNode's claim, bound to the caller's transaction. It reports whether a binding was made.
func (s *Service) bindNode(ctx context.Context, q *sqlc.Queries, orgID, siteID, nodeID uuid.UUID) (bool, error) {
	cur, err := q.GetNodeSiteBinding(ctx, sqlc.GetNodeSiteBindingParams{ID: nodeID, OrgID: orgID})
	if err == pgx.ErrNoRows {
		return false, apierr.NotFound("node_or_site_not_found", "no such node in this organization, or the site is not in this organization")
	}
	if err != nil {
		return false, err
	}
	if cur.Valid {
		if cur.Bytes == siteID {
			return false, nil // already bound to THIS site — idempotent no-op (resume-safe)
		}
		return false, apierr.Conflict("node_already_bound_to_site", "this gateway is already bound to another site; unbind it first")
	}
	// Unbound at read time → ATOMIC claim. The `site_id IS NULL` predicate in BindNodeToSite is the real
	// guard: under a concurrent bind, only one UPDATE matches, so the read above can never be raced into a
	// silent re-home. On 0 rows we lost the race (or the site is missing) → re-read to classify.
	n, err := q.BindNodeToSite(ctx, sqlc.BindNodeToSiteParams{
		ID: nodeID, OrgID: orgID, SiteID: pgtype.UUID{Bytes: siteID, Valid: true},
	})
	if pgerr.IsUnique(err) {
		return false, apierr.Conflict("site_has_gateway", "this site already has a gateway (single-node v1); unbind it first")
	}
	if err != nil {
		return false, err
	}
	if n == 1 {
		return true, nil
	}
	// 0 rows: a concurrent bind claimed the gateway first, or the site does not exist. Re-read to emit the
	// right typed error — NEVER an orphaning silent success.
	cur2, err := q.GetNodeSiteBinding(ctx, sqlc.GetNodeSiteBindingParams{ID: nodeID, OrgID: orgID})
	if err != nil {
		if err == pgx.ErrNoRows {
			return false, apierr.NotFound("node_or_site_not_found", "no such node in this organization, or the site is not in this organization")
		}
		return false, err
	}
	if cur2.Valid {
		if cur2.Bytes == siteID {
			return false, nil // the racer bound us to THIS same site → idempotent no-op
		}
		return false, apierr.Conflict("node_already_bound_to_site", "this gateway is already bound to another site; unbind it first")
	}
	// Still unbound → the claim's EXISTS(site) clause failed: the site is not in this org.
	return false, apierr.NotFound("node_or_site_not_found", "no such node in this organization, or the site is not in this organization")
}

// requireGatewayCarrier is the shared carrier boundary for both direct Site binding and
// Route a LAN. An AI Agent is a Node identity but not a LAN gateway; accepting it here
// would create a Site whose routes can never be truthfully served. Legacy NULL kind is
// deliberately fail-closed: the control plane has no authoritative declaration that it
// is a gateway, so the operator must enroll an explicitly declared gateway instead.
func (s *Service) requireGatewayCarrier(ctx context.Context, orgID, nodeID uuid.UUID) error {
	node, err := s.q.GetNodeForOrg(ctx, sqlc.GetNodeForOrgParams{ID: nodeID, OrgID: orgID})
	if err == pgx.ErrNoRows {
		return apierr.NotFound("node_or_site_not_found", "no such node in this organization, or the site is not in this organization")
	}
	if err != nil {
		return err
	}
	if node.Status != "active" || node.EnrolledKind == nil || *node.EnrolledKind != "gateway" {
		return apierr.Conflict("node_not_gateway_eligible", "this node is not an active gateway eligible to carry a Site LAN")
	}
	return nil
}

// UnbindNode detaches a node from its site — the SITE entity survives (the point of D6:
// replace-node is unbind-old + bind-new; site identity + subnets are untouched).
func (s *Service) UnbindNode(ctx context.Context, actor, orgID, nodeID uuid.UUID) error {
	return s.withTx(ctx, func(q *sqlc.Queries) error {
		// Read the binding first so the audit row names the site the gateway left (SSI-5).
		cur, err := q.GetNodeSiteBinding(ctx, sqlc.GetNodeSiteBindingParams{ID: nodeID, OrgID: orgID})
		if err != nil && err != pgx.ErrNoRows {
			return err
		}
		n, err := q.UnbindNode(ctx, sqlc.UnbindNodeParams{ID: nodeID, OrgID: orgID})
		if err != nil {
			return ipsecguard.ResourceConflict(err)
		}
		if n == 0 {
			return apierr.NotFound("node_not_found", "no such node in this organization")
		}
		if !cur.Valid {
			return nil // it was bound to no site: nothing left a site, nothing to record
		}
		return s.auditSite(ctx, q, orgID, actor, cur.Bytes, "site.gateway_unbound", map[string]any{"node_id": nodeID.String()})
	})
}

// UnbindSiteNode detaches a gateway node from the site (D6 replace-node = unbind-old then bind-new). S8.6 #3:
// with an explicit nodeID the caller names WHICH node — post the single-node lift a site may hold several
// gateways, so an arbitrary pick could unbind the wrong one. S8.6 #6 compat: a nil nodeID (the legacy
// bodyless DELETE shape) resolves to the site's SOLE gateway; a multi-gateway site then requires an explicit
// id (409). The exact scoped UPDATE (id + org + site) unbinds only the named node; 0 rows → a deterministic
// 404.
func (s *Service) UnbindSiteNode(ctx context.Context, actor, orgID, siteID, nodeID uuid.UUID) error {
	if _, err := s.GetSite(ctx, orgID, siteID); err != nil { // org-check the site
		return err
	}
	if nodeID == uuid.Nil { // bodyless legacy caller (#6): unbind the site's sole gateway, deterministically
		ids, err := s.q.ListNodeIDsForSite(ctx, sqlc.ListNodeIDsForSiteParams{
			SiteID: pgtype.UUID{Bytes: siteID, Valid: true}, OrgID: orgID,
		})
		if err != nil {
			return err
		}
		switch len(ids) {
		case 0:
			return apierr.NotFound("site_no_gateway", "this site has no bound gateway to unbind")
		case 1:
			nodeID = ids[0]
		default:
			return apierr.Conflict("multiple_gateways", "this site has multiple gateways; specify node_id")
		}
	}
	// SSI-5: the unbind and its audit row commit together.
	return s.withTx(ctx, func(q *sqlc.Queries) error {
		n, err := q.UnbindNodeFromSite(ctx, sqlc.UnbindNodeFromSiteParams{
			NodeID: nodeID, OrgID: orgID, SiteID: pgtype.UUID{Bytes: siteID, Valid: true},
		})
		if err != nil {
			return ipsecguard.ResourceConflict(err)
		}
		if n == 0 {
			return apierr.NotFound("node_not_bound_to_site", "no such gateway bound to this site in this organization")
		}
		return s.auditSite(ctx, q, orgID, actor, siteID, "site.gateway_unbound", map[string]any{"node_id": nodeID.String()})
	})
}

// SiteReferences is what points at a site: the counts the UI shows BEFORE a delete (D4 cascade preview)
// and on the site page's reverse link (D1). A rule is referenced if it names the site as src OR dst.
type SiteReferences struct {
	RuleCount   int64
	SubnetCount int64
}

// GetReferences returns the rule + subnet counts referencing a site (org-checked). ONE read serves both
// the D1 reverse link and the D4 cascade preview.
func (s *Service) GetReferences(ctx context.Context, orgID, siteID uuid.UUID) (SiteReferences, error) {
	if _, err := s.GetSite(ctx, orgID, siteID); err != nil {
		return SiteReferences{}, err
	}
	rules, err := s.q.CountPolicyRulesReferencingSite(ctx, sqlc.CountPolicyRulesReferencingSiteParams{
		OrgID: orgID, DstSiteID: pgtype.UUID{Bytes: siteID, Valid: true},
	})
	if err != nil {
		return SiteReferences{}, err
	}
	subs, err := s.q.ListSiteSubnets(ctx, siteID)
	if err != nil {
		return SiteReferences{}, err
	}
	return SiteReferences{RuleCount: rules, SubnetCount: int64(len(subs))}, nil
}

// DeleteSite deletes a site and cascades its subnets + site-referencing policy rules (ON DELETE CASCADE);
// the bound gateway is unbound (nodes.site_id -> NULL via the FK). Org-checked (404 cross-org/absent). The
// delete + its audit share ONE tx (a swallowed audit poisons the tx — the swallowed-audit law); the audit
// records the real cascade counts computed before the delete, never "may affect".
func (s *Service) DeleteSite(ctx context.Context, actor, orgID, siteID uuid.UUID) error {
	// GetReferences org-checks the site (its own GetSite) and returns the real cascade counts for the audit
	// — so no separate top-level GetSite (review #4: it was a redundant duplicate query).
	refs, err := s.GetReferences(ctx, orgID, siteID)
	if err != nil {
		return err
	}
	return s.withTx(ctx, func(q *sqlc.Queries) error {
		if _, err := agentaccessguard.LockDestination(ctx, q, orgID, "site", siteID); err != nil {
			return err
		}
		live, err := agentaccessguard.LiveDestinationRequests(ctx, q, orgID, "site", siteID)
		if err != nil {
			return err
		}
		if live != 0 {
			return apierr.Conflict("agent_access_destination_in_use", fmt.Sprintf("%d pending or approved agent access requests reference this site", live))
		}
		versions, err := q.CountAgentPolicyTemplateSiteReferences(ctx, sqlc.CountAgentPolicyTemplateSiteReferencesParams{OrgID: orgID, DstSiteID: pgtype.UUID{Bytes: siteID, Valid: true}})
		if err != nil {
			return err
		}
		if versions != 0 {
			return apierr.Conflict("agent_policy_template_destination", fmt.Sprintf("%d immutable agent policy template versions reference this site", versions))
		}
		n, err := q.DeleteSite(ctx, sqlc.DeleteSiteParams{ID: siteID, OrgID: orgID})
		if err != nil {
			return ipsecguard.ResourceConflict(err)
		}
		if n == 0 {
			return apierr.NotFound("site_not_found", "no such site in this organization")
		}
		return s.auditSite(ctx, q, orgID, actor, siteID, "site.deleted", map[string]any{
			"rules_deleted": refs.RuleCount, "subnets_released": refs.SubnetCount,
		})
	})
}

// auditSite writes a site-targeted audit row. Returns its error — swallowing it inside the delete tx
// would poison the commit (swallowed-audit law); auditTarget preserves that.
func (s *Service) auditSite(ctx context.Context, q *sqlc.Queries, orgID, actor, siteID uuid.UUID, action string, meta map[string]any) error {
	return s.auditTarget(ctx, q, orgID, actor, "site", siteID.String(), action, meta)
}

// ListPendingSubnets returns the org's advertised-but-unapproved subnets (the admin review queue).
func (s *Service) ListPendingSubnets(ctx context.Context, orgID uuid.UUID) ([]sqlc.ListPendingSiteSubnetsForOrgRow, error) {
	return s.q.ListPendingSiteSubnetsForOrg(ctx, orgID)
}

// ApproveSubnet approves an advertised (pending) site subnet after the ONE disjointness validator
// (D5/D7): it must be disjoint from the org's OTHER approved site subnets, the device pool CIDR, and
// reserved ranges. On refusal it stays pending and the refusal is AUDITED (outcome-not-error — the
// audit must survive the failed approval, so it is written OUTSIDE the approve tx, S7.5.5 law). On
// success the approval is audited in-tx. Idempotent: approving an already-approved subnet is a no-op.
// (v1 reserved ranges = none — a seam; the validator already takes the third input.)
func (s *Service) ApproveSubnet(ctx context.Context, actor, orgID, subnetID uuid.UUID) error {
	var refusal *subnetguard.Overlap
	var inadmissible error
	var inadmissibleCIDR string
	var candidate netip.Prefix
	err := s.withTx(ctx, func(q *sqlc.Queries) error {
		if e := q.LockDeviceKey(ctx, orgID.String()); e != nil {
			return e
		}
		if _, e := q.LockProviderRangeOrganization(ctx, orgID); e != nil {
			return e
		}

		sub, e := q.GetSiteSubnetForOrg(ctx, sqlc.GetSiteSubnetForOrgParams{ID: subnetID, OrgID: orgID})
		if e != nil {
			if e == pgx.ErrNoRows {
				return apierr.NotFound("subnet_not_found", "no such site subnet in this organization")
			}
			return e
		}
		candidate = sub.Cidr
		ov, bad, e := s.approveSubnetTx(ctx, q, actor, orgID, sub.ID, sub.Cidr, sub.Status)
		if e != nil {
			return e
		}
		// A refusal COMMITS as a no-op; the audit + typed error happen OUTSIDE (they must survive it).
		refusal = ov
		if bad != nil {
			inadmissible, inadmissibleCIDR = bad, sub.Cidr.String()
		}
		return nil
	})
	if err != nil {
		return subnetsrc.ProviderConflict(err)
	}
	if inadmissible != nil {
		// Audited outside the tx for the same reason as an overlap refusal: the record must survive it.
		code := "range_refused"
		var ae *apierr.Error
		if errors.As(inadmissible, &ae) {
			code = ae.Code
		}
		_ = s.audit(ctx, s.q, orgID, actor, subnetID, "site.subnet_approval_refused",
			map[string]any{"reason": code, "cidr": inadmissibleCIDR})
		return inadmissible
	}
	if refusal != nil {
		// AUDIT the refusal in its own committed op (it must survive the refusal), then return typed.
		_ = s.audit(ctx, s.q, orgID, actor, subnetID, "site.subnet_approval_refused",
			map[string]any{"overlap_class": string(refusal.Class), "overlaps": refusal.With.String()})
		_, owner := s.rangeOwner(ctx, orgID, *refusal)
		return overlapRefusal(candidate, *refusal, owner)
	}
	return nil
}

// approveSubnetTx is the approval body bound to the caller's transaction, which must already hold
// LockDeviceKey + LockProviderRangeOrganization (in that order). It returns the overlap that refused the
// candidate, or the admissibility refusal, without writing anything in either case; on success it
// approves and audits in the tx. Shared by ApproveSubnet and RouteLAN (SMOKE-FIX-2 D1), so the short
// path's approval is the long path's approval.
func (s *Service) approveSubnetTx(ctx context.Context, q *sqlc.Queries, actor, orgID, subnetID uuid.UUID, cidr netip.Prefix, status string) (*subnetguard.Overlap, error, error) {
	if status == "approved" {
		return nil, nil, nil // idempotent no-op
	}
	// SSI-1: a range advertised before the admissibility gate existed may still be pending. It is
	// refused here, typed, and stays pending for the operator to remove; nothing is approved.
	if e := admissibleRange(cidr); e != nil {
		return nil, e, nil
	}
	// M6: the disjointness read is serialized against every other range-writing seam (ResizePool +
	// k8s.RegisterCluster) by the org advisory locks the caller holds. Without them, a subnet-approval
	// racing a cluster registration (or a pool resize) could both pass the READ-COMMITTED check on a set
	// that excludes the other's uncommitted range, committing an overlap the unique index can't catch.
	// The candidate is PENDING, so it is NOT in the approved-only list — the WHOLE approved set goes to the
	// validator. (A prior `a.Cidr != sub.Cidr` filter here was a BYPASS wearing a convenience costume: it
	// exempted the exact-duplicate-CIDR collision — the ONE class the org-wide check most needs, since
	// site_subnets uniqueness is per-SITE, not per-org, so two sites CAN advertise the same CIDR. See the
	// validator-input-filtering law in docs/S8.1-decisions.md.) The whole input set (approved subnets +
	// pool + the org's cluster VIP ranges + IPsec reservations) is assembled by the shared collector —
	// S10.3 F2: a new range class joins EVERY seam, and no caller can silently omit one.
	ranges, e := subnetguard.Collect(ctx, subnetsrc.Source{Q: q}, orgID)
	if e != nil {
		return nil, nil, e
	}
	if ov, ok := subnetguard.Check(cidr, ranges); !ok {
		return &ov, nil, nil
	}
	if e := q.VersionProviderRangeOrganization(ctx, orgID); e != nil {
		return nil, nil, e
	}
	if _, e := q.ApproveSiteSubnet(ctx, subnetID); e != nil {
		return nil, nil, e
	}
	return nil, nil, s.audit(ctx, q, orgID, actor, subnetID, "site.subnet_approved", map[string]any{"cidr": cidr.String()})
}

// rangeOwner names the network that owns an overlapping APPROVED range, so a refusal can say "Network B"
// instead of a class name (SMOKE-FIX-2 D5). It reads outside any transaction: a failed read must not
// abort the caller's tx, and an unresolved owner only makes the sentence less specific, never wrong.
func (s *Service) rangeOwner(ctx context.Context, orgID uuid.UUID, ov subnetguard.Overlap) (uuid.UUID, string) {
	if ov.Class != subnetguard.ClassSiteSubnet {
		return uuid.Nil, ""
	}
	subs, err := s.q.ListSiteSubnetsForOrg(ctx, orgID)
	if err != nil {
		return uuid.Nil, ""
	}
	for _, ss := range subs {
		if ss.Cidr.Masked() != ov.With.Masked() {
			continue
		}
		site, err := s.q.GetSite(ctx, sqlc.GetSiteParams{ID: ss.SiteID, OrgID: orgID})
		if err != nil {
			return uuid.Nil, ""
		}
		return site.ID, site.Name
	}
	return uuid.Nil, ""
}

// overlapRefusal is the ONE refusal sentence for a range the disjointness validator refused (SMOKE-FIX-2
// D5). The code stays `subnet_not_disjoint`; the text is for people: it names the network (or what else
// owns the addresses) and the range, and says what to do. No internal class names, no roadmap.
func overlapRefusal(cidr netip.Prefix, ov subnetguard.Overlap, owner string) error {
	c := cidr.Masked().String()
	if ov.Class == subnetguard.ClassSiteSubnet && ov.With.Masked() == cidr.Masked() {
		if owner == "" {
			return apierr.Conflict("subnet_not_disjoint", c+" is already the range of another network. Choose a different range.")
		}
		return apierr.Conflict("subnet_not_disjoint", c+" is already the range of the network "+owner+". Choose a different range.")
	}
	tail := "Choose a range that does not overlap."
	if ov.Class == subnetguard.ClassSiteSubnet && owner != "" {
		tail = "Choose a range that does not overlap, or change the range of " + owner + " first."
	}
	return apierr.Conflict("subnet_not_disjoint", c+" overlaps "+subnetguard.Describe(ov, owner)+". "+tail)
}

// RemoveSubnet un-advertises a site subnet (WF-5). Correcting a mis-advertised subnet no longer needs a
// whole-site delete. A pending subnet just vanishes; an APPROVED subnet's route is withdrawn from every
// gateway on the next reconcile (finalizeArtifact drops it from the topology's approved set — the standard
// full-sweep, the same path DeleteSite relies on). Audited in-tx (swallowed-audit law: the audit error
// propagates, so a mystery commit-rollback can't hide a removal).
func (s *Service) RemoveSubnet(ctx context.Context, actor, orgID, subnetID uuid.UUID) error {
	err := s.withTx(ctx, func(q *sqlc.Queries) error {
		if e := q.LockDeviceKey(ctx, orgID.String()); e != nil {
			return e
		}
		if _, e := q.LockProviderRangeOrganization(ctx, orgID); e != nil {
			return e
		}

		sub, e := q.GetSiteSubnetForOrg(ctx, sqlc.GetSiteSubnetForOrgParams{ID: subnetID, OrgID: orgID})
		if e != nil {
			if e == pgx.ErrNoRows {
				return apierr.NotFound("subnet_not_found", "no such site subnet in this organization")
			}
			return e
		}
		if sub.Status == "approved" {
			if e := q.VersionProviderRangeOrganization(ctx, orgID); e != nil {
				return e
			}
		}
		if e := q.DeleteSiteSubnet(ctx, subnetID); e != nil {
			return e
		}
		// F4 — the full-sweep law's DNS instance: a forward whose resolver lived IN this subnet is now
		// unreachable (SetDNSForward only ever admitted a resolver inside an approved subnet). Sweep those
		// forwards in the same tx so a stale row can't keep directing a zone's queries at an unrouted
		// resolver. Forwards with resolvers elsewhere are kept. The removed set is named in the audit.
		site, e := q.GetSite(ctx, sqlc.GetSiteParams{ID: sub.SiteID, OrgID: orgID})
		if e != nil {
			return e
		}
		kept := make([]DNSForward, 0)
		swept := make([]string, 0)
		for _, en := range decodeDNS(site.DnsForwarding) {
			if ip, err := netip.ParseAddr(en.ResolverIP); err == nil && sub.Cidr.Contains(ip) {
				swept = append(swept, en.Domain)
				continue
			}
			kept = append(kept, en)
		}
		if len(swept) > 0 {
			raw, e := json.Marshal(kept)
			if e != nil {
				return e
			}
			if e := q.SetSiteDNSForwarding(ctx, sqlc.SetSiteDNSForwardingParams{ID: sub.SiteID, DnsForwarding: raw}); e != nil {
				return e
			}
		}
		return s.audit(ctx, q, orgID, actor, subnetID, "site.subnet_removed", map[string]any{
			"cidr": sub.Cidr.String(), "was_status": sub.Status, "dns_forwards_swept": swept,
		})
	})
	return subnetsrc.ProviderConflict(err)
}

// LAN egress modes (SSI-8): how a site's LAN sees traffic that arrives from other sites.
const (
	LANEgressPreserveSource = "preserve_source" // the remote address is kept; the LAN needs a return route
	LANEgressGatewayAddress = "gateway_address" // the site's gateways translate it to their own LAN address
)

// LANEgressMinPolicyVersion is the first artifact version that carries the translation. A gateway that
// reports a lower ceiling would REFUSE the artifact and deny everything, so the setting is refused first.
const LANEgressMinPolicyVersion = 15

// SetLANEgress chooses how the site's LAN sees remote-site traffic (SSI-8). Audited old→new in the same
// transaction; a no-op change writes nothing. Choosing gateway_address is REFUSED while any active gateway
// of the site cannot render it: the alternative is that gateway refusing its whole artifact, which is a
// site outage the operator did not ask for. Returning to preserve_source is always allowed.
func (s *Service) SetLANEgress(ctx context.Context, actor, orgID, siteID uuid.UUID, mode string) (sqlc.Site, error) {
	if mode != LANEgressPreserveSource && mode != LANEgressGatewayAddress {
		return sqlc.Site{}, apierr.BadRequest("invalid_lan_egress", "lan_egress must be preserve_source or gateway_address")
	}
	var out sqlc.Site
	err := s.withTx(ctx, func(q *sqlc.Queries) error {
		cur, err := q.GetSite(ctx, sqlc.GetSiteParams{ID: siteID, OrgID: orgID})
		if err != nil {
			if err == pgx.ErrNoRows {
				return apierr.NotFound("site_not_found", "no such site in this organization")
			}
			return err
		}
		if cur.LanEgress == mode {
			out = cur
			return nil
		}
		if mode == LANEgressGatewayAddress {
			gateways, err := q.ListSiteGatewayPolicyVersions(ctx, sqlc.ListSiteGatewayPolicyVersionsParams{
				OrgID: orgID, SiteID: pgtype.UUID{Bytes: siteID, Valid: true},
			})
			if err != nil {
				return err
			}
			for _, g := range gateways {
				if g.MaxPolicyVersion < LANEgressMinPolicyVersion {
					return apierr.Conflict("gateway_upgrade_required",
						"gateway "+g.Name+" cannot translate site traffic yet; upgrade it before choosing the gateway address for this network")
				}
			}
		}
		updated, err := q.SetSiteLANEgress(ctx, sqlc.SetSiteLANEgressParams{ID: siteID, OrgID: orgID, LanEgress: mode})
		if err != nil {
			return err
		}
		out = updated
		return s.auditSite(ctx, q, orgID, actor, siteID, "site.lan_egress_changed", map[string]any{"from": cur.LanEgress, "to": mode})
	})
	if err != nil {
		return sqlc.Site{}, err
	}
	return out, nil
}
