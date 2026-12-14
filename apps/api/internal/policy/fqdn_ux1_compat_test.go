package policy_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/tunnexio/tunnex/apps/api/internal/policy"
	"github.com/tunnexio/tunnex/apps/api/internal/policyspec"
)

// FQDN-UX-1 upgrade safety (D2, applied to D9/D10/D11 too). The demo and walk gateways run agent 0.1.61,
// which reports max_policy_version 16. The fixture below holds every FQDN shape this story touches: a
// device hostname rule, a site-source hostname rule, an HA pair whose standby is not the hub, and a
// DNS-records profile. compatGolden was captured from main (648dba56) BEFORE any FQDN-UX-1 change, so the
// test compares the new compiler with the old one, not with itself.
var (
	compatSite      = uuid.MustParse("00000000-0000-0000-0000-0000000f0051")
	compatSrcSite   = uuid.MustParse("00000000-0000-0000-0000-0000000f0052")
	compatActive    = uuid.MustParse("00000000-0000-0000-0000-0000000f00a1")
	compatStandby   = uuid.MustParse("00000000-0000-0000-0000-0000000f00a2")
	compatSrcGW     = uuid.MustParse("00000000-0000-0000-0000-0000000f00b1")
	compatHub       = uuid.MustParse("00000000-0000-0000-0000-0000000f00c1")
	compatEdge      = uuid.MustParse("00000000-0000-0000-0000-0000000f00d1")
	compatDevice    = uuid.MustParse("00000000-0000-0000-0000-0000000f0de1")
	compatLocalDev  = uuid.MustParse("00000000-0000-0000-0000-0000000f0de2")
	compatWeb       = uuid.MustParse("00000000-0000-0000-0000-0000000f0e01")
	compatRecords   = uuid.MustParse("00000000-0000-0000-0000-0000000f0e02")
	compatConfig    = uuid.MustParse("00000000-0000-0000-0000-0000000f0c01")
	compatRecordsPr = uuid.MustParse("00000000-0000-0000-0000-0000000f0c02")
	compatRuleWeb   = uuid.MustParse("00000000-0000-0000-0000-0000000f0f01")
	compatRuleSite  = uuid.MustParse("00000000-0000-0000-0000-0000000f0f02")
	compatRuleRec   = uuid.MustParse("00000000-0000-0000-0000-0000000f0f03")
)

func compatSnapshot() policy.Snapshot {
	web := &policy.FQDNGeneration{
		ResourceID: compatWeb, SelectedSiteID: compatSite, SelectedGatewayID: compatActive,
		ResolverConfigID: compatConfig, ResolverProfileID: compatConfig, ResolverMatchSuffix: "corp.example", ResolverConfigVersion: 3,
		Answers: []string{"10.20.0.80", "10.20.0.81"}, ResolverAddresses: []string{"10.20.0.53/32"},
	}
	records := &policy.FQDNGeneration{
		ResourceID: compatRecords, SelectedSiteID: compatSite, SelectedGatewayID: compatActive,
		ResolverConfigID: compatConfig, ResolverProfileID: compatRecordsPr, ResolverMatchSuffix: "apps.internal", ResolverConfigVersion: 3,
		Answers: []string{"10.20.0.90"},
	}
	return policy.Snapshot{
		Mode: policy.ModeEnforcing, FQDNResourcesLicensed: true, FQDNResourcesEnabled: true,
		GatewayDNSAddress: "10.99.0.1",
		Devices: []policy.Device{
			{ID: compatDevice, UserID: uAlice, NodeID: compatEdge, AssignedIP: "10.99.0.10", Kind: "human"},
			{ID: compatLocalDev, UserID: uAlice, NodeID: compatActive, AssignedIP: "10.99.0.11", Kind: "human"},
		},
		Memberships: []policy.Membership{{GroupID: gAdmins, UserID: uAlice}},
		FQDNResources: []policy.FQDNResource{
			{ID: compatWeb, FQDN: "web.corp.example", Protocol: "tcp", PortLow: 443, PortHigh: 443, Active: web},
			{ID: compatRecords, FQDN: "wiki.apps.internal", Protocol: "tcp", PortLow: 443, PortHigh: 443, Active: records},
		},
		FQDNRuleReferences: []policy.FQDNRuleReference{
			{PolicyRuleID: compatRuleWeb, FQDNResourceID: compatWeb},
			{PolicyRuleID: compatRuleSite, FQDNResourceID: compatWeb},
			{PolicyRuleID: compatRuleRec, FQDNResourceID: compatRecords},
		},
		Rules: []policy.Rule{
			{ID: compatRuleWeb, SrcGroupID: gAdmins, DstKind: "fqdn_resource"},
			{ID: compatRuleSite, SrcKind: "site", SrcSiteID: compatSrcSite, DstKind: "fqdn_resource"},
			{ID: compatRuleRec, SrcGroupID: gAdmins, DstKind: "fqdn_resource"},
		},
		SiteSubnets: []policy.SiteSubnet{{SiteID: compatSite, CIDR: "10.20.0.0/24"}, {SiteID: compatSrcSite, CIDR: "10.30.0.0/24"}},
		SiteNodes: []policy.SiteNode{
			{SiteID: compatSite, NodeID: compatActive}, {SiteID: compatSite, NodeID: compatStandby},
			{SiteID: compatSrcSite, NodeID: compatSrcGW}, {SiteID: compatSrcSite, NodeID: compatHub, Endpoint: "hub.example:51820"},
		},
		ActiveHub: compatHub,
	}
}

func compatNodes() []uuid.UUID {
	return []uuid.UUID{compatActive, compatStandby, compatSrcGW, compatHub, compatEdge}
}

func compatRender(t *testing.T, out map[uuid.UUID]policyspec.Compiled) map[string]string {
	t.Helper()
	rendered := map[string]string{}
	for _, node := range compatNodes() {
		c, ok := out[node]
		if !ok {
			t.Fatalf("node %s missing from compile", node)
		}
		b, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(b)
		rendered[node.String()] = policyspec.CanonicalHash(c) + " " + hex.EncodeToString(sum[:])
	}
	return rendered
}

// compatGolden: CanonicalHash + sha256 of the full JSON artifact per node, compiled by main (648dba56).
var compatGolden = map[string]string{
	"00000000-0000-0000-0000-0000000f00a1": "4d7f27a1d29c 9660cb24669c9b4a170507fb9edec7d920860ac2aa0967fbb32d119cbc0006f4",
	"00000000-0000-0000-0000-0000000f00a2": "baad9241f860 c8b40a601f5abfcc2635010a3c8763ac10f94b88fc7d7e7e7e8fed3dc8d4fe94",
	"00000000-0000-0000-0000-0000000f00b1": "c9179981fbf3 5dabd319813df06866d0ac0a400a8a20b508efa18f5509a84c1bca3dabbbb758",
	"00000000-0000-0000-0000-0000000f00c1": "d9f8991ba7cd 1e52d0178f5e3cc24501c45d92aeb035f605eebdf7b8dacd51377388581b8c4b",
	"00000000-0000-0000-0000-0000000f00d1": "c7841c1bf4dc f894d2e079dedecbcac9574303304de7c25484604509fc312deeac90149cca62",
}

var compatFreshUntil = time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)

// compatSnapshotAsBuilt is compatSnapshot as the FQDN-UX-1 snapshot builder now fills it: generations carry
// FreshUntil, the records generation names the gateway DNS address as its resolver (D9), and the reported
// policy ceiling of every gateway is known.
func compatSnapshotAsBuilt(ceiling int) policy.Snapshot {
	s := compatSnapshot()
	s.FQDNResources = append([]policy.FQDNResource(nil), s.FQDNResources...)
	for i := range s.FQDNResources {
		g := *s.FQDNResources[i].Active
		g.FreshUntil = compatFreshUntil
		if g.ResourceID == compatRecords {
			g.GatewayDNSResolver = true
			g.ResolverAddresses = []string{"10.99.0.1/32"}
		}
		s.FQDNResources[i].Active = &g
	}
	s.TunnexRanges = []string{"10.99.0.0/24"}
	if ceiling > 0 {
		s.NodePolicyVersions = map[uuid.UUID]int{}
		for _, n := range compatNodes() {
			s.NodePolicyVersions[n] = ceiling
		}
	}
	return s
}

// D2 (+D9, D11): an agent that reports policy version 16, or reports nothing, receives exactly the artifact
// and hash main served it.
func TestFQDNUX1OldAgentsGetByteIdenticalPolicy(t *testing.T) {
	for name, s := range map[string]policy.Snapshot{
		"no ceiling reported": compatSnapshotAsBuilt(0),
		"agent 0.1.61 (v16)":  compatSnapshotAsBuilt(16),
	} {
		got := compatRender(t, policy.Compile(s))
		for node, want := range compatGolden {
			if got[node] != want {
				t.Errorf("%s: node %s artifact changed for an old agent:\n got %s\nwant %s", name, node, got[node], want)
			}
		}
	}
}

func allowsWith(entries []policyspec.AllowEntry, src, dst string) []policyspec.AllowEntry {
	var out []policyspec.AllowEntry
	for _, e := range entries {
		if e.SrcIP == src && e.DstCIDR == dst {
			out = append(out, e)
		}
	}
	return out
}

// D2: a gateway that knows the expiry gets it on every FQDN-managed entry (and only there), at v17, in the hash.
func TestFQDNUX1NewAgentsGetFQDNExpiry(t *testing.T) {
	out := policy.Compile(compatSnapshotAsBuilt(policy.FQDNExpiryPolicyVersion))
	edge := out[compatEdge]
	if edge.Version != policy.FQDNExpiryPolicyVersion {
		t.Fatalf("expiry-carrying artifact must be v%d, got v%d", policy.FQDNExpiryPolicyVersion, edge.Version)
	}
	for _, e := range edge.Allow {
		if e.FQDNManaged && e.FQDNExpiresAt != compatFreshUntil.Add(5*time.Minute).Unix() { // D18: +60 s slack, up to 10:05
			t.Fatalf("FQDN-managed entry lacks the generation expiry: %+v", e)
		}
		if !e.FQDNManaged && e.FQDNExpiresAt != 0 {
			t.Fatalf("ordinary entry must never expire: %+v", e)
		}
	}
	old := policy.Compile(compatSnapshotAsBuilt(16))[compatEdge]
	if policyspec.CanonicalHash(edge) == policyspec.CanonicalHash(old) {
		t.Fatal("the expiry is enforcement and must be in the hash")
	}
}

// D2 dedup: a manual CIDR grant on the same tuple keeps the entry permanent, whatever the rule order.
func TestFQDNUX1ManualTupleNeverExpires(t *testing.T) {
	manual := uuid.New()
	ruleManual := uuid.New()
	for _, manualFirst := range []bool{true, false} {
		s := compatSnapshotAsBuilt(policy.FQDNExpiryPolicyVersion)
		s.Resources = []policy.Resource{{ID: manual, CIDR: "10.20.0.80/32", Protocol: "tcp", PortLow: 443, PortHigh: 443}}
		rule := policy.Rule{ID: ruleManual, SrcGroupID: gAdmins, DstKind: "resource", DstResourceID: manual}
		if manualFirst {
			s.Rules = append([]policy.Rule{rule}, s.Rules...)
		} else {
			s.Rules = append(s.Rules, rule)
		}
		entries := allowsWith(policy.Compile(s)[compatEdge].Allow, "10.99.0.10", "10.20.0.80/32")
		if len(entries) != 1 || entries[0].FQDNExpiresAt != 0 {
			t.Fatalf("manualFirst=%v: a tuple also granted by a manual rule must not expire: %+v", manualFirst, entries)
		}
	}
}

// D11 (verify first): an HA pair whose standby is not the hub. Main left the standby deny-all (see the
// golden: version 4, allow null), so after failover the standby dropped the device's hostname traffic.
func TestFQDNUX1EverySiteGatewayEnforces(t *testing.T) {
	out := policy.Compile(compatSnapshotAsBuilt(policy.FQDNExpiryPolicyVersion))
	standby := out[compatStandby]
	for _, src := range []string{"10.99.0.10", "10.30.0.0/24"} {
		for _, dst := range []string{"10.20.0.80/32", "10.20.0.81/32"} {
			if len(allowsWith(standby.Allow, src, dst)) != 1 {
				t.Fatalf("standby must enforce %s -> %s after failover, got %+v", src, dst, standby.Allow)
			}
		}
	}
	if len(standby.FQDNGenerations) == 0 {
		t.Fatal("standby must carry the generation for selective withdrawal")
	}
	// Gated per target: a v16 standby keeps its old artifact even when everything else is new.
	s := compatSnapshotAsBuilt(policy.FQDNExpiryPolicyVersion)
	s.NodePolicyVersions[compatStandby] = 16
	if got := compatRender(t, policy.Compile(s))[compatStandby.String()]; got != compatGolden[compatStandby.String()] {
		t.Fatalf("a v16 standby must keep main's artifact, got %s", got)
	}
}

// D9: a DNS-records profile hostname rule also allows the device's DNS to its gateway's DNS address on the
// selected gateway, scoped to that profile, as forwarding profiles already do.
func TestFQDNUX1RecordsProfileAllowsGatewayDNS(t *testing.T) {
	out := policy.Compile(compatSnapshotAsBuilt(policy.FQDNExpiryPolicyVersion))
	active := out[compatActive]
	for _, proto := range []policyspec.Protocol{policyspec.ProtoUDP, policyspec.ProtoTCP} {
		found := false
		for _, e := range allowsWith(active.Allow, "10.99.0.11", "10.99.0.1/32") {
			if e.Protocol == proto && e.PortLow == 53 && e.PortHigh == 53 && !e.FQDNManaged && e.DNSResolverProfileID == compatRecordsPr.String() && e.FQDNExpiresAt == 0 {
				found = true
			}
		}
		if !found {
			t.Fatalf("records profile must allow %s/53 to the gateway DNS address, got %+v", proto, active.Allow)
		}
	}
	// The device on another gateway asks its own gateway, which does not hold the records: nothing there.
	for _, node := range compatNodes() {
		if len(allowsWith(out[node].Allow, "10.99.0.10", "10.99.0.1/32")) != 0 {
			t.Fatalf("node %s: a device on another gateway must not get the records DNS allow", node)
		}
	}
	// Zone delivery follows the same gate as the allow.
	forwards := policy.DeviceFQDNForwardsFromSnapshotForTest(compatSnapshotAsBuilt(policy.FQDNExpiryPolicyVersion), compatLocalDev, nil)
	if len(forwards) != 1 || forwards[0].Domain != "apps.internal" || forwards[0].ResolverIP != "10.99.0.1" {
		t.Fatalf("records zone must be delivered to the device on the selected gateway, got %+v", forwards)
	}
	if got := policy.DeviceFQDNForwardsFromSnapshotForTest(compatSnapshotAsBuilt(16), compatLocalDev, nil); len(got) != 0 {
		t.Fatalf("a v16 gateway gets no records allow, so the client must not get the zone either: %+v", got)
	}
}

// D9 end to end on the gateway: the records profile delivered to the selected gateway must list the local
// device in AllowedSources, so its DNS proxy answers (the firewall allow alone is not enough). Another
// records profile on the same gateway gains nothing from this permission (it is profile-scoped).
func TestFQDNUX1RecordsProfileAuthorizesDeviceAtGatewayProxy(t *testing.T) {
	active := policy.Compile(compatSnapshotAsBuilt(policy.FQDNExpiryPolicyVersion))[compatActive]
	records := policy.IPsecDNSProfile{Profile: policyspec.DNSResolverProfile{ProfileID: compatRecordsPr.String(), ZoneSuffixes: []string{"apps.internal"},
		StaticRecords: []policyspec.DNSStaticRecord{{Name: "wiki.apps.internal", Type: "A", Value: "10.20.0.90", TTL: 300}}}}
	got := policy.DNSProfileForAllowedTraffic(records, active.Allow, "10.99.0.1")
	found := false
	for _, src := range got.AllowedSources {
		found = found || src == "10.99.0.11/32"
	}
	if !found {
		t.Fatalf("local device must be an allowed DNS source of the records profile, got %v", got.AllowedSources)
	}
	other := records
	other.Profile.ProfileID = uuid.NewString()
	if got := policy.DNSProfileForAllowedTraffic(other, active.Allow, "10.99.0.1"); len(got.AllowedSources) != 0 {
		t.Fatalf("an unrelated records profile must gain no source, got %v", got.AllowedSources)
	}
	// Old gateway: no source (unchanged from main).
	old := policy.Compile(compatSnapshotAsBuilt(16))[compatActive]
	if got := policy.DNSProfileForAllowedTraffic(records, old.Allow, "10.99.0.1"); len(got.AllowedSources) != 0 {
		t.Fatalf("a v16 gateway's records profile must keep no source, got %v", got.AllowedSources)
	}
}

// D18 + slack: the wire expiry is (bound + 60 s) rounded UP to the next 5-minute Unix boundary. Two
// refreshes whose bounds fall in one window give the same expiry and hash; the next window changes them.
func TestFQDNUX1ExpiryRoundsUpToFiveMinuteWindow(t *testing.T) {
	at := func(fresh time.Time) policyspec.Compiled {
		s := compatSnapshotAsBuilt(policy.FQDNExpiryPolicyVersion)
		for i := range s.FQDNResources {
			g := *s.FQDNResources[i].Active
			g.FreshUntil = fresh
			s.FQDNResources[i].Active = &g
		}
		return policy.Compile(s)[compatEdge]
	}
	base := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC) // 10:00:00 + 60 s -> 10:05:00
	first, second := at(base.Add(10*time.Second)), at(base.Add(3*time.Minute+59*time.Second))
	if policyspec.CanonicalHash(first) != policyspec.CanonicalHash(second) {
		t.Fatal("two refreshes in one window must keep the same hash")
	}
	for _, e := range first.Allow {
		if e.FQDNManaged && e.FQDNExpiresAt != base.Add(5*time.Minute).Unix() {
			t.Fatalf("expiry must be 10:05:00, got %d", e.FQDNExpiresAt)
		}
	}
	if policyspec.CanonicalHash(at(base.Add(4*time.Minute+1*time.Second))) == policyspec.CanonicalHash(first) {
		t.Fatal("a bound in the next window must change the expiry and hash")
	}
	exact := at(base.Add(4 * time.Minute)) // 10:04:00 + 60 s = 10:05:00 exactly: stays on the boundary
	for _, e := range exact.Allow {
		if e.FQDNManaged && e.FQDNExpiresAt != base.Add(5*time.Minute).Unix() {
			t.Fatalf("a boundary value must not move to the next window, got %d", e.FQDNExpiresAt)
		}
	}
}
