package policy_test

import (
	"net/netip"
	"testing"

	"github.com/google/uuid"

	"github.com/tunnexio/tunnex/apps/api/internal/policy"
	"github.com/tunnexio/tunnex/apps/api/internal/policyspec"
)

func fqdnAnswerSnapshot(answers ...string) policy.Snapshot {
	s := compatSnapshotAsBuilt(16)
	s.FQDNResources = append([]policy.FQDNResource(nil), s.FQDNResources[:1]...)
	g := *s.FQDNResources[0].Active
	g.Answers = answers
	s.FQDNResources[0].Active = &g
	s.Rules = s.Rules[:1]
	s.FQDNRuleReferences = s.FQDNRuleReferences[:1]
	return s
}

func fqdnManagedDestinations(out map[uuid.UUID]policyspec.Compiled) map[string]bool {
	dsts := map[string]bool{}
	for _, c := range out {
		for _, e := range c.Allow {
			if e.FQDNManaged {
				dsts[e.DstCIDR] = true
			}
		}
	}
	return dsts
}

// D1 (compiler re-check): a generation naming a device tunnel address, or an address outside the selected
// site's approved ranges, compiles no allow even if a resolver lane let it through.
func TestFQDNUX1CompilerRefusesTunnexAndOutOfRangeAnswers(t *testing.T) {
	for name, answers := range map[string][]string{
		"device tunnel address": {"10.99.0.10"},
		"gateway DNS address":   {"10.99.0.1"},
		"outside routed ranges": {"172.16.5.5"},
		"public address":        {"8.8.8.8"},
		"other site's range":    {"10.30.0.7"},
		"one bad of two":        {"10.20.0.80", "172.16.5.5"},
	} {
		s := fqdnAnswerSnapshot(answers...)
		if got := fqdnManagedDestinations(policy.Compile(s)); len(got) != 0 {
			t.Errorf("%s: compiled %v", name, got)
		}
	}
	// A site range that overlaps the device pool must not reopen the pool (Tunnex ranges win).
	s := fqdnAnswerSnapshot("10.99.0.10")
	s.SiteSubnets = append(s.SiteSubnets, policy.SiteSubnet{SiteID: compatSite, CIDR: "10.99.0.0/24"})
	if got := fqdnManagedDestinations(policy.Compile(s)); len(got) != 0 {
		t.Fatalf("device pool answer compiled through an overlapping site range: %v", got)
	}
	if got := fqdnManagedDestinations(policy.Compile(fqdnAnswerSnapshot("10.20.0.80"))); !got["10.20.0.80/32"] {
		t.Fatalf("an answer inside the approved range must still compile, got %v", got)
	}
}

// D10 (verify first). Main compiled allows for answers anywhere (the golden fixture's old behavior, and
// TestFQDNResourceExpandsActiveGenerationWithExactL4Scope used 8.8.8.8), and the split-tunnel route set is
// the approved site ranges, so such an answer had an allow but no route. With F4 every compiled answer is
// inside an approved range, so the routes clients already receive cover it; no host route is needed.
func TestFQDNUX1SplitTunnelRoutesCoverEveryAcceptedAnswer(t *testing.T) {
	s := fqdnAnswerSnapshot("10.20.0.80", "10.20.0.81")
	routed := []netip.Prefix{}
	for _, subnet := range s.SiteSubnets { // what sites.ListRoutedRanges returns: every approved subnet
		routed = append(routed, netip.MustParsePrefix(subnet.CIDR))
	}
	dsts := fqdnManagedDestinations(policy.Compile(s))
	if len(dsts) != 2 {
		t.Fatalf("expected both answers compiled, got %v", dsts)
	}
	for dst := range dsts {
		addr := netip.MustParsePrefix(dst).Addr()
		covered := false
		for _, r := range routed {
			covered = covered || r.Contains(addr)
		}
		if !covered {
			t.Fatalf("compiled answer %s has no split-tunnel route", dst)
		}
	}
}
