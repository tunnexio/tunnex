package fqdnresolver

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/tunnexio/tunnex/apps/api/internal/policyspec"
)

func prefixes(raw ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(raw))
	for _, r := range raw {
		out = append(out, netip.MustParsePrefix(r))
	}
	return out
}

// The demo shape: site LAN 10.20.0.0/24, device pool 10.99.0.0/24 (gateway WireGuard and DNS at .1),
// a Kubernetes VIP range. The approved ranges are the site's approved subnets (F4).
func ux1Policy() *AnswerPolicy {
	return &AnswerPolicy{
		Approved: prefixes("10.20.0.0/24"),
		Refused:  prefixes("10.99.0.0/24", "fd99::/64", "10.250.0.0/24"),
	}
}

// D1: an answer naming a device tunnel address, a gateway address or a pool VIP never opens anything, and
// an answer outside the approved ranges is dropped (F4). Every dropped address is reported.
func TestFQDNUX1AnswerPolicy(t *testing.T) {
	cases := []struct {
		name     string
		records  []Record
		accepted []string
		dropped  []string
	}{
		{"device tunnel address", []Record{a("app.corp", "10.99.0.10", time.Minute)}, nil, []string{"10.99.0.10"}},
		{"gateway DNS address", []Record{a("app.corp", "10.99.0.1", time.Minute)}, nil, []string{"10.99.0.1"}},
		{"pool VIP", []Record{a("app.corp", "10.250.0.7", time.Minute)}, nil, []string{"10.250.0.7"}},
		{"outside approved ranges", []Record{a("app.corp", "172.16.5.5", time.Minute)}, nil, []string{"172.16.5.5"}},
		{"public address", []Record{a("app.corp", "8.8.8.8", time.Minute)}, nil, []string{"8.8.8.8"}},
		{"inside", []Record{a("app.corp", "10.20.0.80", time.Minute)}, []string{"10.20.0.80"}, nil},
		{"one of two outside", []Record{a("app.corp", "10.20.0.80", time.Minute), a("app.corp", "172.16.5.5", time.Minute)}, []string{"10.20.0.80"}, []string{"172.16.5.5"}},
		// A Tunnex address poisons its whole family, as a prohibited address already does.
		{"tunnex address taints family", []Record{a("app.corp", "10.20.0.80", time.Minute), a("app.corp", "10.99.0.10", time.Minute)}, nil, []string{"10.20.0.80", "10.99.0.10"}},
		{"IPv6 outside IPv4-only ranges", []Record{a("app.corp", "10.20.0.80", time.Minute), aaaa("app.corp", "fd20::80", time.Minute)}, []string{"10.20.0.80"}, []string{"fd20::80"}},
	}
	for _, tc := range cases {
		var l Lifecycle
		r := &fixtureResolver{responses: []Response{answer(tc.records...)}}
		s := l.RefreshWithPolicy(context.Background(), time.Now(), r, selected, "app.corp", ux1Policy())
		got := []string{}
		if s.Active != nil {
			for _, x := range s.Active.Addresses {
				got = append(got, x.String())
			}
		}
		dropped := []string{}
		for _, x := range s.Dropped {
			dropped = append(dropped, x.String())
		}
		if !equalStrings(got, tc.accepted) || !equalStrings(dropped, tc.dropped) {
			t.Errorf("%s: accepted %v dropped %v, want %v / %v", tc.name, got, dropped, tc.accepted, tc.dropped)
		}
		if len(tc.accepted) == 0 {
			if s.Withdrawal == nil || s.Withdrawal.Cause != WithdrawalOutsideApprovedRanges || !errors.Is(s.Failure, ErrOutsideApprovedRanges) {
				t.Errorf("%s: every answer dropped must withdraw as outside approved ranges, got %+v", tc.name, s)
			}
		}
	}
	// No policy (legacy callers and tests) keeps the old behavior exactly.
	var l Lifecycle
	s := l.Refresh(context.Background(), time.Now(), &fixtureResolver{responses: []Response{answer(a("app.corp", "8.8.8.8", time.Minute))}}, selected, "app.corp")
	if s.Active == nil || len(s.Dropped) != 0 {
		t.Fatalf("Refresh without a policy must not filter: %+v", s)
	}
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

type graceStore struct {
	memoryStore
	mu        sync.Mutex
	graceErr  error
	graces    []time.Time
	outside   [][]netip.Addr
	outsideAt []time.Time
}

func (s *graceStore) Grace(_ context.Context, _ Work, at time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.graces = append(s.graces, at)
	return s.graceErr == nil, s.graceErr
}

func (s *graceStore) WithdrawOutsideApprovedRanges(_ context.Context, _ Work, dropped []netip.Addr, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.outside = append(s.outside, dropped)
	s.outsideAt = append(s.outsideAt, at)
	return nil
}

// D12 + D1 at the scheduler: only a timeout or SERVFAIL asks the store for grace; NXDOMAIN, an empty answer,
// a disagreement or an unbound context withdraw at once; an all-dropped answer withdraws with its addresses.
func TestFQDNUX1SchedulerGraceOnlyForTimeoutAndSERVFAIL(t *testing.T) {
	cases := []struct {
		name      string
		resolver  *fixtureResolver
		wantGrace bool
		withdraw  WithdrawalCause
	}{
		{"timeout", &fixtureResolver{err: errors.New("deadline")}, true, ""},
		{"gateway deadline", &fixtureResolver{err: ErrTimeout}, true, ""},
		{"gateway disconnected", &fixtureResolver{err: ErrGatewayDNSRPCUnavailable}, true, ""},
		{"servfail", &fixtureResolver{responses: []Response{{Status: StatusSERVFAIL}}}, true, ""},
		{"nxdomain", &fixtureResolver{responses: []Response{{Status: StatusNXDOMAIN}}}, false, WithdrawalNXDOMAIN},
		{"empty answer", &fixtureResolver{responses: []Response{answer()}}, false, WithdrawalSERVFAIL},
		{"unbound context", &fixtureResolver{err: ErrUnboundContext}, false, WithdrawalTimeout},
		{"protocol integrity", &fixtureResolver{err: ErrGatewayDNSRPCIdentity}, false, WithdrawalTimeout},
		{"disagreement", &fixtureResolver{responses: []Response{answer(a("x.corp", "10.20.0.1", time.Minute)), answer(a("x.corp", "10.20.0.2", time.Minute))}}, false, WithdrawalDisagreement},
	}
	for _, tc := range cases {
		w := work("x.corp")
		store := &graceStore{memoryStore: memoryStore{work: []Work{w}}}
		NewScheduler(store, tc.resolver, SchedulerConfig{}).Tick(context.Background())
		if gotGrace := len(store.graces) == 1; gotGrace != tc.wantGrace {
			t.Errorf("%s: grace asked=%v want %v", tc.name, gotGrace, tc.wantGrace)
		}
		if tc.wantGrace && len(store.withdrawn) != 0 {
			t.Errorf("%s: a kept grace must not withdraw: %v", tc.name, store.withdrawn)
		}
		if !tc.wantGrace && (len(store.withdrawn) != 1 || store.withdrawn[0] != tc.withdraw) {
			t.Errorf("%s: withdrawn %v want %v", tc.name, store.withdrawn, tc.withdraw)
		}
	}
	// Grace refused by the store (over, or no active generation): withdraw with the real cause.
	for _, refusal := range []error{ErrGraceOver, ErrNoActiveGeneration} {
		store := &graceStore{memoryStore: memoryStore{work: []Work{work("x.corp")}}, graceErr: refusal}
		NewScheduler(store, &fixtureResolver{responses: []Response{{Status: StatusSERVFAIL}}}, SchedulerConfig{}).Tick(context.Background())
		if len(store.withdrawn) != 1 || store.withdrawn[0] != WithdrawalSERVFAIL {
			t.Errorf("%v: must withdraw after grace refusal, got %v", refusal, store.withdrawn)
		}
	}
	// A transient store error neither keeps nor withdraws; the next tick retries.
	store := &graceStore{memoryStore: memoryStore{work: []Work{work("x.corp")}}, graceErr: errors.New("db down")}
	NewScheduler(store, &fixtureResolver{err: ErrTimeout}, SchedulerConfig{}).Tick(context.Background())
	if len(store.withdrawn) != 0 {
		t.Fatalf("a transient grace error must not withdraw: %v", store.withdrawn)
	}
	// All answers dropped by the D1 policy: withdrawn with the dropped addresses.
	w := work("x.corp")
	w.AnswerPolicy = ux1Policy()
	store = &graceStore{memoryStore: memoryStore{work: []Work{w}}}
	NewScheduler(store, &fixtureResolver{responses: []Response{answer(a("x.corp", "10.99.0.10", time.Minute))}}, SchedulerConfig{}).Tick(context.Background())
	if len(store.outside) != 1 || len(store.outside[0]) != 1 || store.outside[0][0].String() != "10.99.0.10" || len(store.published) != 0 {
		t.Fatalf("all-dropped answer must withdraw as outside approved ranges with the address: %+v", store)
	}
}

// D1 on a DNS-records profile: the generation must equal its fixed records (StaticGenerationMatches), so a
// partial drop would publish a generation the snapshot adapter rejects. A records profile is therefore
// all-or-nothing: any dropped record withdraws the resource as outside approved ranges.
func TestFQDNUX1RecordsProfileDropIsAllOrNothing(t *testing.T) {
	w := work("app.office.test")
	w.ResolverConfig = ResolverConfig{ID: "cfg", Version: 1, ProfileID: "p", MatchedSuffix: "office.test", StaticRecords: []StaticRecord{
		{Name: "app.office.test", Type: "A", Value: "10.20.0.80", TTL: 300},
		{Name: "app.office.test", Type: "A", Value: "172.16.5.5", TTL: 300},
	}}
	w.AnswerPolicy = ux1Policy()
	store := &graceStore{memoryStore: memoryStore{work: []Work{w}}}
	NewScheduler(store, &fixtureResolver{}, SchedulerConfig{}).Tick(context.Background())
	if len(store.published) != 0 || len(store.outside) != 1 || len(store.outside[0]) != 2 {
		t.Fatalf("records profile with one record outside must withdraw with both records listed: published %v outside %v withdrawn %v", store.published, store.outside, store.withdrawn)
	}
}

// Review finding 1: the AWS IPsec application path keeps main's behavior — a timeout withdraws at once,
// no grace.
func TestFQDNUX1NoGraceOnApplicationPath(t *testing.T) {
	w := work("app.corp")
	w.ApplicationIPsecPath = &policyspec.FQDNApplicationIPsecPath{ConnectionID: uuid.NewString(), ConfigurationRevision: 1}
	store := &graceStore{memoryStore: memoryStore{work: []Work{w}}}
	NewScheduler(store, &fixtureResolver{err: ErrTimeout}, SchedulerConfig{}).Tick(context.Background())
	if len(store.graces) != 0 || len(store.withdrawn) != 1 || store.withdrawn[0] != WithdrawalTimeout {
		t.Fatalf("application path must withdraw at once: graces %v withdrawn %v", store.graces, store.withdrawn)
	}
}
