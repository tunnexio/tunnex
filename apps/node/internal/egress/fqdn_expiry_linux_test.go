//go:build linux

package egress

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/tunnexio/tunnex/apps/node/internal/nodepolicy"
)

// FQDN-UX-1 D2: a gateway cut off from the control plane keeps the last policy it received. When an
// FQDN-managed entry's expiry passes, the next reconcile enforces the policy without it (and flushes its
// flows), keeps every other entry, and still reports the hash the control plane pushed.
func TestExpiredFQDNEntryIsWithdrawnLocallyAndOthersKept(t *testing.T) {
	now := time.Unix(1797242400, 0)
	received := &nodepolicy.Compiled{Version: 17, Mode: nodepolicy.ModeEnforcing, Allow: []nodepolicy.AllowEntry{
		{SrcIP: "10.99.0.10", DstCIDR: "10.20.0.80/32", Protocol: "tcp", PortLow: 443, PortHigh: 443, RuleID: "fqdn", FQDNManaged: true, FQDNExpiresAt: now.Unix() + 60},
		{SrcIP: "10.99.0.10", DstCIDR: "10.0.5.0/24", Protocol: "tcp", PortLow: 5432, PortHigh: 5432, RuleID: "cidr"},
	}, FQDNGenerations: []nodepolicy.FQDNGeneration{{ResourceID: "r", Name: "web.corp.example", Generation: "g1", Answers: []string{"10.20.0.80/32"}}}}
	var flushed []flowTuple
	clock := now
	m := &Manager{apply: func(context.Context, string) error { return nil }, now: func() time.Time { return clock }, ctFlush: func(_ context.Context, tuples []flowTuple) (int, error) {
		flushed = append(flushed, tuples...)
		return len(tuples), nil
	}}
	m.SetFQDNBaselinePath(filepath.Join(t.TempDir(), "fqdn-baseline.json"))

	// Before expiry: the received policy itself is enforced.
	effective := nodepolicy.WithoutExpiredFQDN(received, m.clock())
	if err := m.applyEffective(context.Background(), "live", received, effective); err != nil {
		t.Fatal(err)
	}
	m.drainFlush(context.Background())
	if len(m.appliedAllow) != 2 || len(flushed) != 0 {
		t.Fatalf("before expiry everything stays: applied %+v flushed %+v", m.appliedAllow, flushed)
	}
	if next, ok := nodepolicy.NextFQDNExpiry(received, m.clock()); !ok || next.Unix() != now.Unix()+60 {
		t.Fatalf("the loop must be told to wake at the expiry, got %v %v", next, ok)
	}

	// After expiry, still no new policy: the FQDN entry goes, its flows are flushed, the CIDR grant stays.
	clock = now.Add(61 * time.Second)
	effective = nodepolicy.WithoutExpiredFQDN(received, m.clock())
	if err := m.applyEffective(context.Background(), "expired", received, effective); err != nil {
		t.Fatal(err)
	}
	m.drainFlush(context.Background())
	if len(m.appliedAllow) != 1 || m.appliedAllow[0].RuleID != "cidr" {
		t.Fatalf("only the ordinary grant may remain: %+v", m.appliedAllow)
	}
	if len(flushed) != 1 || flushed[0].ruleID != "fqdn" {
		t.Fatalf("the expired FQDN tuple's flows must be flushed, got %+v", flushed)
	}
	if got := m.appliedHash; got != nodepolicy.CanonicalHash(received) {
		t.Fatalf("applied hash must stay the pushed hash %s, got %s", nodepolicy.CanonicalHash(received), got)
	}

	// A refreshed policy (new expiry, same tuple) restores the entry; a changed expiry alone never flushes.
	refreshed := *received
	refreshed.Allow = append([]nodepolicy.AllowEntry(nil), received.Allow...)
	refreshed.Allow[0].FQDNExpiresAt = clock.Unix() + 300
	flushed = nil
	if err := m.applyEffective(context.Background(), "refreshed", &refreshed, nodepolicy.WithoutExpiredFQDN(&refreshed, m.clock())); err != nil {
		t.Fatal(err)
	}
	again := refreshed
	again.Allow = append([]nodepolicy.AllowEntry(nil), refreshed.Allow...)
	again.Allow[0].FQDNExpiresAt = clock.Unix() + 600
	if err := m.applyEffective(context.Background(), "renewed", &again, nodepolicy.WithoutExpiredFQDN(&again, m.clock())); err != nil {
		t.Fatal(err)
	}
	m.drainFlush(context.Background())
	if len(m.appliedAllow) != 2 || len(flushed) != 0 {
		t.Fatalf("a renewed expiry must neither drop nor flush: applied %+v flushed %+v", m.appliedAllow, flushed)
	}
}
