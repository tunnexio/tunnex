package nodepolicy_test

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/tunnexio/tunnex/apps/node/internal/nodepolicy"
)

// CROSS-MODULE GOLDEN: apps/api/internal/policyspec has the IDENTICAL fixtures and
// expected hex (its own golden test). This twin-golden pair is the only guard pinning
// both CanonicalHash implementations (and both struct's field order/tags) to the same
// canonical bytes across the two modules. If this test and policyspec's disagree,
// pushed-vs-applied staleness comparison is broken — fix the drifted struct, do NOT
// just update one golden.
func TestCanonicalHashGolden(t *testing.T) {
	enforcing := &nodepolicy.Compiled{
		Version: 4, NodeID: "node-a", Mode: nodepolicy.ModeEnforcing, Mesh: false,
		Allow: []nodepolicy.AllowEntry{
			{SrcIP: "10.99.0.10", DstCIDR: "10.0.5.0/24", Protocol: "tcp", PortLow: 5432, PortHigh: 5432},
			{SrcIP: "10.99.0.10", DstCIDR: "10.99.0.20/32", Protocol: "any"},
		},
	}
	if got := nodepolicy.CanonicalHash(enforcing); got != "56814207daee" {
		t.Fatalf("enforcing golden = %q, want 56814207daee (policyspec twin must match)", got)
	}
	mesh := &nodepolicy.Compiled{Version: 4, NodeID: "node-a", Mode: nodepolicy.ModeOff, Mesh: true}
	if got := nodepolicy.CanonicalHash(mesh); got != "5696d2570ee8" {
		t.Fatalf("mesh golden = %q, want 5696d2570ee8 (policyspec twin must match)", got)
	}
	// S8.2 v5 twin: a CIDR-SOURCE (site LAN) grant — must hash IDENTICALLY to the policyspec side.
	siteSrc := &nodepolicy.Compiled{
		Version: 5, NodeID: "node-a", Mode: nodepolicy.ModeEnforcing, Mesh: false,
		Allow: []nodepolicy.AllowEntry{{SrcIP: "10.1.0.0/24", DstCIDR: "10.2.0.0/24", Protocol: "any"}},
	}
	if got := nodepolicy.CanonicalHash(siteSrc); got != "92a15b8df267" {
		t.Fatalf("v5 site-source golden = %q, want 92a15b8df267 (policyspec twin must match)", got)
	}
	// S21 v9 twin: selected resolver configuration provenance is part of the
	// FQDN generation's enforcement identity. Keep this fixture byte-identical
	// to policyspec.TestCanonicalHashGolden.
	fqdn := &nodepolicy.Compiled{
		Version: 9, NodeID: "node-fqdn", Mode: nodepolicy.ModeEnforcing, Mesh: false,
		Allow: []nodepolicy.AllowEntry{{
			SrcIP: "10.99.0.10", DstCIDR: "10.20.0.8/32", Protocol: "tcp",
			PortLow: 443, PortHigh: 443, FQDNManaged: true,
		}},
		FQDNGenerations: []nodepolicy.FQDNGeneration{{
			ResourceID: "resource-a", Name: "api.internal.tunnex.io", Generation: "generation-a",
			ResolverConfigID: "66666666-6666-6666-6666-666666666666", ResolverConfigVersion: 3,
			Answers: []string{"10.20.0.8/32"},
		}},
	}
	if got := nodepolicy.CanonicalHash(fqdn); got != "d02a9bd7f2ff" {
		t.Fatalf("v9 FQDN provenance golden = %q, want d02a9bd7f2ff (policyspec twin must match)", got)
	}
	// FQDN-UX-1 v17 twin of policyspec.TestCanonicalHashGolden: the expiry is hashed.
	expiring := *fqdn
	expiring.Version = 17
	expiring.Allow = append([]nodepolicy.AllowEntry(nil), fqdn.Allow...)
	expiring.Allow[0].FQDNExpiresAt = 1797242400
	if got := nodepolicy.CanonicalHash(&expiring); got != "781b7bc9bc5a" {
		t.Fatalf("v17 FQDN expiry golden = %q, want 781b7bc9bc5a (policyspec twin must match)", got)
	}
	if nodepolicy.CanonicalHash(nil) != "" {
		t.Fatal("nil policy must hash to empty (mesh/none)")
	}
}

// FQDN-UX-1 D2: the agent drops an expired FQDN-managed entry and keeps every other entry, without
// touching the received policy (its hash stays what the control plane pushed).
func TestWithoutExpiredFQDNDropsOnlyExpiredFQDNEntries(t *testing.T) {
	if nodepolicy.MaxSupportedVersion < 17 {
		t.Fatal("this agent must accept the v17 expiry artifact")
	}
	now := time.Unix(1797242400, 0)
	received := &nodepolicy.Compiled{Version: 17, Mode: nodepolicy.ModeEnforcing, Allow: []nodepolicy.AllowEntry{
		{SrcIP: "10.99.0.10", DstCIDR: "10.20.0.80/32", Protocol: "tcp", PortLow: 443, PortHigh: 443, FQDNManaged: true, FQDNExpiresAt: now.Unix()},      // expired (at the second)
		{SrcIP: "10.99.0.10", DstCIDR: "10.20.0.81/32", Protocol: "tcp", PortLow: 443, PortHigh: 443, FQDNManaged: true, FQDNExpiresAt: now.Unix() + 60}, // live
		{SrcIP: "10.99.0.10", DstCIDR: "10.20.0.82/32", Protocol: "tcp", PortLow: 443, PortHigh: 443, FQDNManaged: true},                                 // no expiry (older control plane)
		{SrcIP: "10.99.0.10", DstCIDR: "10.20.0.53/32", Protocol: "udp", PortLow: 53, PortHigh: 53},                                                      // ordinary
		{SrcIP: "10.99.0.10", DstCIDR: "10.0.5.0/24", Protocol: "any", FQDNExpiresAt: now.Unix() - 60},                                                   // not FQDN: never dropped
	}}
	before := nodepolicy.CanonicalHash(received)
	effective := nodepolicy.WithoutExpiredFQDN(received, now)
	if len(effective.Allow) != 4 {
		t.Fatalf("exactly the expired FQDN entry must go, got %+v", effective.Allow)
	}
	for _, e := range effective.Allow {
		if e.DstCIDR == "10.20.0.80/32" {
			t.Fatal("expired FQDN entry kept")
		}
	}
	if len(received.Allow) != 5 || nodepolicy.CanonicalHash(received) != before {
		t.Fatal("the received policy must not be mutated")
	}
	if same := nodepolicy.WithoutExpiredFQDN(received, now.Add(-time.Hour)); same != received {
		t.Fatal("nothing expired: the received policy itself is enforced")
	}
	next, ok := nodepolicy.NextFQDNExpiry(received, now)
	if !ok || next.Unix() != now.Unix()+60 {
		t.Fatalf("next expiry = %v %v, want +60s", next, ok)
	}
	if _, ok := nodepolicy.NextFQDNExpiry(effective, now.Add(2*time.Minute)); ok {
		t.Fatal("no future expiry must report none")
	}
}

// DECODE-THEN-REHASH round-trip: the hash the agent computes over what it DECODED from
// the wire must equal the hash the control plane computed over what it MARSHALED —
// i.e. decode(marshal(x)) re-marshals to the same canonical bytes. This is the
// property staleness comparison actually depends on.
func TestCanonicalHashSurvivesWireRoundTrip(t *testing.T) {
	wire := `{"version":4,"node_id":"node-a","mode":"enforcing","mesh":false,"allow":[{"src_ip":"10.99.0.10","dst_cidr":"10.0.5.0/24","protocol":"tcp","port_low":5432,"port_high":5432},{"src_ip":"10.99.0.10","dst_cidr":"10.99.0.20/32","protocol":"any"}]}`
	var c nodepolicy.Compiled
	if err := json.Unmarshal([]byte(wire), &c); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got := nodepolicy.CanonicalHash(&c); got != "56814207daee" {
		t.Fatalf("round-trip hash = %q, want 56814207daee", got)
	}
}

func TestFQDNGenerationResolverProvenanceSurvivesWireRoundTrip(t *testing.T) {
	wire := `{"version":9,"node_id":"node-fqdn","mode":"enforcing","mesh":false,"allow":[{"src_ip":"10.99.0.10","dst_cidr":"10.20.0.8/32","protocol":"tcp","port_low":443,"port_high":443,"fqdn_managed":true}],"fqdn_generations":[{"resource_id":"resource-a","name":"api.internal.tunnex.io","generation":"generation-a","resolver_config_id":"66666666-6666-6666-6666-666666666666","resolver_config_version":3,"answers":["10.20.0.8/32"]}]}`
	var c nodepolicy.Compiled
	if err := json.Unmarshal([]byte(wire), &c); err != nil {
		t.Fatalf("decode FQDN artifact: %v", err)
	}
	if len(c.FQDNGenerations) != 1 || c.FQDNGenerations[0].ResolverConfigID != "66666666-6666-6666-6666-666666666666" || c.FQDNGenerations[0].ResolverConfigVersion != 3 {
		t.Fatalf("agent dropped selected resolver configuration provenance: %+v", c.FQDNGenerations)
	}
	if got := nodepolicy.CanonicalHash(&c); got != "d02a9bd7f2ff" {
		t.Fatalf("FQDN wire round-trip hash = %q, want d02a9bd7f2ff", got)
	}
}

// TWIN of policyspec.TestCanonicalHashRuleIDIsObservabilityOnly — rule_id must be
// invisible to the agent's hash in both directions; an enforcement change must move it.
func TestCanonicalHashRuleIDIsObservabilityOnly(t *testing.T) {
	entry := func(dst, ruleID string) nodepolicy.AllowEntry {
		return nodepolicy.AllowEntry{SrcIP: "10.99.0.10", DstCIDR: dst, Protocol: "tcp", PortLow: 5432, PortHigh: 5432, RuleID: ruleID}
	}
	base := &nodepolicy.Compiled{Version: 2, NodeID: "node-a", Mode: nodepolicy.ModeEnforcing}
	mk := func(dst, ruleID string) *nodepolicy.Compiled {
		c := *base
		c.Allow = []nodepolicy.AllowEntry{entry(dst, ruleID)}
		return &c
	}
	if nodepolicy.CanonicalHash(mk("10.0.5.0/24", "")) != nodepolicy.CanonicalHash(mk("10.0.5.0/24", "r1")) {
		t.Fatal("rule_id present vs absent must NOT change the hash")
	}
	if nodepolicy.CanonicalHash(mk("10.0.5.0/24", "r1")) != nodepolicy.CanonicalHash(mk("10.0.5.0/24", "r2")) {
		t.Fatal("a different rule_id must NOT change the hash (delete+recreate = no flap)")
	}
	if nodepolicy.CanonicalHash(mk("10.0.5.0/24", "r1")) == nodepolicy.CanonicalHash(mk("10.0.6.0/24", "r1")) {
		t.Fatal("changing an enforcement field MUST change the hash")
	}
}

func TestCanonicalHashSubjectsAreObservabilityOnly(t *testing.T) {
	base := &nodepolicy.Compiled{Version: 1, Mode: nodepolicy.ModeEnforcing}
	with := *base
	with.Subjects = []nodepolicy.SubjectAttribution{{SrcIP: "10.99.0.9", DeviceID: "agent-1", Kind: "agent"}}
	if nodepolicy.CanonicalHash(base) != nodepolicy.CanonicalHash(&with) {
		t.Fatal("Subjects must be hash-blind observability metadata")
	}
}

func TestCanonicalHashIncludesFQDNGeneration(t *testing.T) {
	base := &nodepolicy.Compiled{Version: 8, NodeID: "node-a", Mode: nodepolicy.ModeEnforcing, Allow: []nodepolicy.AllowEntry{{SrcIP: "10.99.0.10", DstCIDR: "8.8.8.8/32", Protocol: "tcp", PortLow: 443, PortHigh: 443}},
		FQDNGenerations: []nodepolicy.FQDNGeneration{{ResourceID: "resource-a", Name: "api.example.com", Generation: "1", Answers: []string{"8.8.8.8/32"}}}}
	changed := *base
	changed.FQDNGenerations = []nodepolicy.FQDNGeneration{{ResourceID: "resource-a", Name: "api.example.com", Generation: "2", Answers: []string{"8.8.8.8/32"}}}
	if nodepolicy.CanonicalHash(base) == nodepolicy.CanonicalHash(&changed) {
		t.Fatal("an FQDN generation change must change the applied-policy hash")
	}
}

// TestCanonicalHashDNSForwardsBlind — S8.4 D5 (agent side): DNSForwards is convenience plumbing, out of
// the hash, so the agent's applied hash matches the CP's pushed hash whether or not DNS is configured
// (no false silent_desync from a DNS-only change). Mirror of policyspec's guard.
func TestCanonicalHashDNSForwardsBlind(t *testing.T) {
	base := &nodepolicy.Compiled{Version: 5, NodeID: "node-a", Mode: nodepolicy.ModeEnforcing}
	withDNS := *base
	withDNS.DNSForwards = []nodepolicy.DNSForward{{Domain: "corp.local", ResolverIP: "10.0.0.53"}}
	if nodepolicy.CanonicalHash(base) != nodepolicy.CanonicalHash(&withDNS) {
		t.Fatal("DNSForwards must be hash-blind on the agent side too (else a DNS change false-alarms silent_desync)")
	}
}

// The agent must CAPTURE rule_id off the v2 wire (it stamps flow/deny events with it,
// D6) — while the hash stays blind to it (equal to the rule_id-free equivalent).
func TestWireRuleIDCapturedButHashBlind(t *testing.T) {
	wire := `{"version":2,"node_id":"node-a","mode":"enforcing","mesh":false,"allow":[{"src_ip":"10.99.0.10","dst_cidr":"10.0.5.0/24","protocol":"tcp","port_low":5432,"port_high":5432,"rule_id":"rule-uuid-1"}]}`
	var withID nodepolicy.Compiled
	if err := json.Unmarshal([]byte(wire), &withID); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if withID.Allow[0].RuleID != "rule-uuid-1" {
		t.Fatalf("agent must capture rule_id for event stamping, got %q", withID.Allow[0].RuleID)
	}
	noID := withID
	noID.Allow = []nodepolicy.AllowEntry{{SrcIP: "10.99.0.10", DstCIDR: "10.0.5.0/24", Protocol: "tcp", PortLow: 5432, PortHigh: 5432}}
	if nodepolicy.CanonicalHash(&withID) != nodepolicy.CanonicalHash(&noID) {
		t.Fatal("captured rule_id must not perturb the applied-hash (metadata-blind staleness)")
	}
}

// TestWireSrcDeviceIDCapturedButHashBlind (v3, S7.5.4): the agent decodes src_device_id
// from a v3 wire artifact (for flow-event stamping) but it stays OUT of the applied hash.
func TestWireSrcDeviceIDCapturedButHashBlind(t *testing.T) {
	wire := `{"version":3,"node_id":"node-a","mode":"enforcing","mesh":false,"allow":[{"src_ip":"10.99.0.10","dst_cidr":"10.0.5.0/24","protocol":"tcp","port_low":5432,"port_high":5432,"rule_id":"r1","src_device_id":"dev-uuid-1"}]}`
	var withDev nodepolicy.Compiled
	if err := json.Unmarshal([]byte(wire), &withDev); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if withDev.Allow[0].SrcDeviceID != "dev-uuid-1" {
		t.Fatalf("agent must capture src_device_id for event stamping, got %q", withDev.Allow[0].SrcDeviceID)
	}
	noDev := withDev
	noDev.Allow = []nodepolicy.AllowEntry{{SrcIP: "10.99.0.10", DstCIDR: "10.0.5.0/24", Protocol: "tcp", PortLow: 5432, PortHigh: 5432, RuleID: "r1"}}
	if nodepolicy.CanonicalHash(&withDev) != nodepolicy.CanonicalHash(&noDev) {
		t.Fatal("captured src_device_id must not perturb the applied-hash")
	}
}

func TestFQDNDeviceAndResolverScopeAreEnforcementHash(t *testing.T) {
	base := &nodepolicy.Compiled{Version: 14, Allow: []nodepolicy.AllowEntry{{SrcIP: "10.99.0.2/32", DstCIDR: "10.20.0.9/32", Protocol: "tcp", FQDNManaged: true, FQDNDeviceID: "device-a", DNSResolverProfileID: "profile-a"}}}
	original := nodepolicy.CanonicalHash(base)
	base.Allow[0].FQDNDeviceID = "device-b"
	if nodepolicy.CanonicalHash(base) == original {
		t.Fatal("device reenrollment kept enforcement hash")
	}
	base.Allow[0].FQDNDeviceID = "device-a"
	base.Allow[0].DNSResolverProfileID = "profile-b"
	if nodepolicy.CanonicalHash(base) == original {
		t.Fatal("resolver profile scope kept enforcement hash")
	}
}
