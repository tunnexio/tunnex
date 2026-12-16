package nodes

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/tunnexio/tunnex/apps/api/db/sqlc"
	"github.com/tunnexio/tunnex/apps/api/internal/policyspec"
)

// TestArtifactCarriesSiteLANMasquerade — SSI-8. A gateway whose site chose gateway_address carries the flag
// (and therefore v15) once it has a remote range to translate; the other site's gateway, left on
// preserve_source, keeps the artifact it had before, byte for byte.
func TestArtifactCarriesSiteLANMasquerade(t *testing.T) {
	fresh := time.Now()
	awsSite, gcpSite := idAt(0xA), idAt(0xB)
	aws := gw(1, "aws:51820", "WJexHKl8fSOeqTI5Kb0ubME/F7jK9Zz8PFQ+dSFnIx0=", nil, &fresh)
	aws.SiteID = pgtype.UUID{Bytes: awsSite, Valid: true}
	gcp := gw(2, "gcp:51820", "n35dScrlS43upSjeakGVSQ/rjbN1YOix++yJxWLK3wo=", nil, &fresh)
	gcp.SiteID = pgtype.UUID{Bytes: gcpSite, Valid: true}
	subnets := map[uuid.UUID][]string{awsSite: {"172.31.37.55/32"}, gcpSite: {"10.70.0.0/24"}}
	nodeOf := func(g sqlc.ListSiteGatewaysForOrgRow) sqlc.Node { return sqlc.Node{ID: g.ID, SiteID: g.SiteID} }
	enforcing := func() *policyspec.Compiled { return &policyspec.Compiled{Mode: "enforcing"} }
	svc := &Service{}

	before := siteTopology{gws: []sqlc.ListSiteGatewaysForOrgRow{aws, gcp}, subnets: subnets, poolCIDR: "10.99.0.0/24"}
	quick := before
	quick.lanMasquerade = map[uuid.UUID]bool{gcpSite: true}

	gcpArtifact := svc.finalizeArtifact(quick, nodeOf(gcp), enforcing())
	if !gcpArtifact.SiteLANMasquerade || gcpArtifact.Version != 15 {
		t.Fatalf("the gateway of a gateway_address site must carry the flag at v15, got flag=%v v%d", gcpArtifact.SiteLANMasquerade, gcpArtifact.Version)
	}
	if len(gcpArtifact.Routes) != 1 || gcpArtifact.Routes[0].DstCIDR != "172.31.37.55/32" {
		t.Fatalf("the flag rides with the remote routes it translates, got %+v", gcpArtifact.Routes)
	}

	// The OTHER site did not opt in: its artifact is exactly what it was before the setting existed.
	awsQuick := svc.finalizeArtifact(quick, nodeOf(aws), enforcing())
	awsBefore := svc.finalizeArtifact(before, nodeOf(aws), enforcing())
	if awsQuick.SiteLANMasquerade || awsQuick.Version != awsBefore.Version || policyspec.CanonicalHash(*awsQuick) != policyspec.CanonicalHash(*awsBefore) {
		t.Fatalf("a preserve_source site must keep its artifact: v%d/%s vs v%d/%s", awsQuick.Version, policyspec.CanonicalHash(*awsQuick), awsBefore.Version, policyspec.CanonicalHash(*awsBefore))
	}

	// With enforcement off (the mesh artifact) the flag is carried the same way.
	if mesh := svc.finalizeArtifact(quick, nodeOf(gcp), nil); !mesh.SiteLANMasquerade || mesh.Version != 15 || !mesh.Mesh {
		t.Fatalf("the mesh artifact of a gateway_address site must carry the flag too, got %+v", mesh)
	}

	// No remote range, nothing to translate: no flag, no version raise.
	alone := siteTopology{gws: []sqlc.ListSiteGatewaysForOrgRow{gcp}, subnets: map[uuid.UUID][]string{gcpSite: {"10.70.0.0/24"}}, lanMasquerade: map[uuid.UUID]bool{gcpSite: true}}
	if only := svc.finalizeArtifact(alone, nodeOf(gcp), enforcing()); only.SiteLANMasquerade || only.Version >= 15 {
		t.Fatalf("a single-site gateway has nothing remote to translate, got flag=%v v%d", only.SiteLANMasquerade, only.Version)
	}
}

// SMOKE-FIX-1 F2: two networks created by the wizard both choose gateway_address, so each gateway
// translates traffic from the other and the link answers in both directions without cloud routes. The
// first network's choice is inert until the second exists (the "alone" case above).
func TestTwoWizardNetworksTranslateBothWays(t *testing.T) {
	fresh := time.Now()
	siteA, siteB := idAt(0xA), idAt(0xB)
	a := gw(1, "a:51820", "WJexHKl8fSOeqTI5Kb0ubME/F7jK9Zz8PFQ+dSFnIx0=", nil, &fresh)
	a.SiteID = pgtype.UUID{Bytes: siteA, Valid: true}
	b := gw(2, "b:51820", "n35dScrlS43upSjeakGVSQ/rjbN1YOix++yJxWLK3wo=", nil, &fresh)
	b.SiteID = pgtype.UUID{Bytes: siteB, Valid: true}
	topo := siteTopology{
		gws:           []sqlc.ListSiteGatewaysForOrgRow{a, b},
		subnets:       map[uuid.UUID][]string{siteA: {"10.20.0.0/24"}, siteB: {"10.30.0.0/24"}},
		poolCIDR:      "10.99.0.0/24",
		lanMasquerade: map[uuid.UUID]bool{siteA: true, siteB: true},
	}
	svc := &Service{}
	for _, tc := range []struct {
		gateway sqlc.ListSiteGatewaysForOrgRow
		remote  string
	}{{a, "10.30.0.0/24"}, {b, "10.20.0.0/24"}} {
		for _, compiled := range []*policyspec.Compiled{{Mode: "enforcing"}, nil} {
			art := svc.finalizeArtifact(topo, sqlc.Node{ID: tc.gateway.ID, SiteID: tc.gateway.SiteID}, compiled)
			if !art.SiteLANMasquerade || len(art.Routes) != 1 || art.Routes[0].DstCIDR != tc.remote {
				t.Fatalf("gateway %v: flag=%v routes=%+v, want translation with a route to %s", tc.gateway.ID, art.SiteLANMasquerade, art.Routes, tc.remote)
			}
		}
	}
}
