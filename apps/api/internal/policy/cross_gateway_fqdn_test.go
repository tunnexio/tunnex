package policy

import (
	"testing"

	"github.com/google/uuid"
	"github.com/tunnexio/tunnex/apps/api/internal/gatewaymesh"
)

func TestCrossGatewayFQDNRefusesDeviceTunnelAnswers(t *testing.T) {
	a, b, relay, site, owner, device, ruleID := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	graph, err := gatewaymesh.Build(true, []gatewaymesh.Gateway{{ID: a, PublicKey: "a"}, {ID: b, PublicKey: "b"}, {ID: relay, PublicKey: "r", Endpoint: "relay.example:51820"}}, []gatewaymesh.Client{{NodeID: a, Address: "10.99.0.2", IPv6Address: "fd99::2"}, {NodeID: b, Address: "10.99.0.3", IPv6Address: "fd99::3"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	resource := fqdnForwardResource("client.internal.example", "internal.example", "10.20.0.53", site, relay)
	resource.Active.Answers = []string{"10.99.0.3"}
	snapshot := Snapshot{Mode: ModeEnforcing, CrossGatewayGraph: graph, FQDNResourcesLicensed: true, FQDNResourcesEnabled: true, Devices: []Device{{ID: device, UserID: owner, NodeID: a, AssignedIP: "10.99.0.2"}}, SiteNodes: []SiteNode{{SiteID: site, NodeID: relay}}, Rules: []Rule{{ID: ruleID, SrcKind: "user", SrcUserID: owner, DstKind: "fqdn_resource"}}, FQDNResources: []FQDNResource{resource}, FQDNRuleReferences: []FQDNRuleReference{{PolicyRuleID: ruleID, FQDNResourceID: resource.ID}}}
	// FQDN-UX-1 D1: an answer naming another device's tunnel address is Tunnex's own address. Main
	// expanded it on every gateway of the client path; now it compiles nowhere, and a refused generation
	// leaves no provenance behind either.
	snapshot.TunnexRanges = []string{"10.99.0.0/24", "fd99::/64"}
	for id, got := range Compile(snapshot) {
		if len(got.Allow) != 0 || len(got.FQDNGenerations) != 0 {
			t.Fatalf("gateway %s: a device tunnel answer must never compile: %+v", id, got)
		}
	}
	// Even with no Tunnex ranges known, F4 refuses it: it is in no approved site range.
	snapshot.TunnexRanges = nil
	for id, got := range Compile(snapshot) {
		if len(got.Allow) != 0 || len(got.FQDNGenerations) != 0 {
			t.Fatalf("gateway %s: an out-of-range answer must never compile: %+v", id, got)
		}
	}
	_ = b
}
