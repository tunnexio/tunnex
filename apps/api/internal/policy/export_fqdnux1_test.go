package policy

import (
	"context"
	"net/netip"
	"testing"

	"github.com/google/uuid"

	"github.com/tunnexio/tunnex/apps/api/internal/fqdnresolver"
	"github.com/tunnexio/tunnex/apps/api/internal/policyspec"
)

// DeviceFQDNForwardsFromSnapshotForTest exposes the pure per-device forward projection to external tests.
func DeviceFQDNForwardsFromSnapshotForTest(s Snapshot, deviceID uuid.UUID, routed []netip.Prefix) []policyspec.DNSForward {
	return deviceFQDNForwardsFromSnapshot(s, deviceID, routed)
}

type fqdnUX1Reader []fqdnresolver.ActiveGeneration

func (r fqdnUX1Reader) ActiveGenerations(context.Context, uuid.UUID) ([]fqdnresolver.ActiveGeneration, error) {
	return r, nil
}

// D9 snapshot side: a DNS-records generation names the selected gateway's DNS address as its one resolver
// and is marked so the compiler treats it as gateway-served; a forwarding-profile generation is unchanged.
func TestFQDNUX1RecordsGenerationResolvesThroughGatewayDNS(t *testing.T) {
	g := fqdnresolver.ActiveGeneration{ResourceID: uuid.New(), Hostname: "app.office.test", Protocol: "tcp", Context: fqdnresolver.Context{ResolverID: uuid.NewString(), GatewayID: uuid.NewString()}, ResolverConfig: fqdnresolver.ResolverConfig{ID: uuid.NewString(), Version: 1, ProfileID: uuid.NewString(), MatchedSuffix: "office.test", StaticRecords: []fqdnresolver.StaticRecord{{Name: "app.office.test", Type: "A", Value: "10.180.10.229", TTL: 300}}}, Addresses: []netip.Addr{netip.MustParseAddr("10.180.10.229")}}
	snap := Snapshot{FQDNResourcesLicensed: true, FQDNResourcesEnabled: true, GatewayDNSAddress: "10.99.0.1"}
	if err := appendActiveFQDNGenerations(context.Background(), &snap, fqdnUX1Reader{g}, uuid.New()); err != nil {
		t.Fatal(err)
	}
	if got := snap.FQDNResources[0].Active; !got.GatewayDNSResolver || len(got.ResolverAddresses) != 1 || got.ResolverAddresses[0] != "10.99.0.1/32" {
		t.Fatalf("records generation must resolve through the gateway DNS address: %+v", got)
	}
	forwarding := g
	forwarding.ResolverConfig.StaticRecords = nil
	forwarding.ResolverConfig.Endpoints = []fqdnresolver.ResolverEndpoint{{Address: netip.MustParseAddr("10.180.0.53"), Port: 53, Transport: "udp"}}
	snap = Snapshot{FQDNResourcesLicensed: true, FQDNResourcesEnabled: true, GatewayDNSAddress: "10.99.0.1", SiteSubnets: []SiteSubnet{{SiteID: uuid.New(), CIDR: "10.180.0.0/16"}}}
	if err := appendActiveFQDNGenerations(context.Background(), &snap, fqdnUX1Reader{forwarding}, uuid.New()); err != nil {
		t.Fatal(err)
	}
	if got := snap.FQDNResources[0].Active; got.GatewayDNSResolver || len(got.ResolverAddresses) != 1 || got.ResolverAddresses[0] != "10.180.0.53/32" {
		t.Fatalf("forwarding generation must keep its own resolver: %+v", got)
	}
}

func TestFQDNUX1ReportedPolicyVersionNeedsTypedNumber(t *testing.T) {
	for raw, want := range map[string]int{`{"max_policy_version":17}`: 17, `{"max_policy_version":"17"}`: 0, `{}`: 0, `garbage`: 0} {
		if got := reportedPolicyVersion([]byte(raw)); got != want {
			t.Fatalf("%s: got %d want %d", raw, got, want)
		}
	}
}
