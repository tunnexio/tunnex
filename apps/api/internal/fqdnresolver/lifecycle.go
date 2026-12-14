// Package fqdnresolver owns the fail-closed DNS answer lifecycle for FQDN
// resources. It deliberately does not use the control-plane's default resolver:
// callers must provide the server-selected Site/Gateway resolver context.
package fqdnresolver

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/tunnexio/tunnex/apps/api/internal/fqdn"
)

const (
	MaxCNAMEDepth  = 8
	MaxAnswers     = 32
	MinTTL         = 30 * time.Second
	MaxTTL         = time.Hour
	RefreshAt      = 80
	LastGoodMaxAge = 5 * time.Minute
)

var (
	ErrUnboundContext    = errors.New("fqdn resolver context is not server-selected")
	ErrTimeout           = errors.New("fqdn resolver timeout")
	ErrNXDOMAIN          = errors.New("fqdn resolver NXDOMAIN")
	ErrSERVFAIL          = errors.New("fqdn resolver SERVFAIL")
	ErrDisagreement      = errors.New("fqdn resolver disagreement")
	ErrAnswerOverflow    = errors.New("fqdn resolver answer overflow")
	ErrCNAMEChain        = errors.New("fqdn resolver invalid CNAME chain")
	ErrNoUsableAddresses = errors.New("fqdn resolver has no usable addresses")
	ErrLastGoodExpired   = errors.New("fqdn resolver last-good expired")
	ErrNoMatchingProfile = errors.New("fqdn resolver has no matching DNS profile")
	// ErrOutsideApprovedRanges (FQDN-UX-1 D1): every answer named a Tunnex address or fell outside the
	// approved routed ranges, so nothing may open.
	ErrOutsideApprovedRanges = errors.New("fqdn resolver answers are outside the approved ranges")
)

// AnswerPolicy is the FQDN-UX-1 D1 answer filter, built by the server from persisted state (never from a
// resolver or a browser). Refused holds Tunnex's own ranges: the device pool (gateway WireGuard and DNS
// addresses included), the IPv6 identity pool, Kubernetes VIP ranges and IPsec tunnel inside ranges. An
// address there poisons its whole family, like a prohibited address. Approved holds the ranges an answer
// may open (F4): the selected site's approved subnets, or the IPsec connection's remote prefixes for an
// IPsec-resolved or application-path resource. An answer outside them is dropped on its own.
type AnswerPolicy struct {
	Approved []netip.Prefix
	Refused  []netip.Prefix
}

func prefixesContain(prefixes []netip.Prefix, a netip.Addr) bool {
	for _, p := range prefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// Filter splits canonical addresses into the accepted and the dropped sets, both in canonical order.
func (p *AnswerPolicy) Filter(addresses []netip.Addr) (accepted, dropped []netip.Addr) {
	if p == nil {
		return addresses, nil
	}
	tainted := map[bool]bool{} // keyed by Is4
	for _, a := range addresses {
		if prefixesContain(p.Refused, a.Unmap()) {
			tainted[a.Unmap().Is4()] = true
		}
	}
	for _, a := range addresses {
		u := a.Unmap()
		if tainted[u.Is4()] || !prefixesContain(p.Approved, u) {
			dropped = append(dropped, a)
			continue
		}
		accepted = append(accepted, a)
	}
	return accepted, dropped
}

// Context identifies the Site/Gateway resolver selected by the server. A public
// control-plane resolver must never be substituted when this context is absent.
// ResolverID is an auditable stable identifier; GatewayID identifies the selected
// execution context, not a browser supplied preference.
type Context struct {
	ResolverID string
	GatewayID  string
}

func (c Context) valid() bool { return c.ResolverID != "" && c.GatewayID != "" }

// ResolverEndpoint is one literal DNS transport target selected and persisted
// by the control plane. Address is never a hostname so carrying this snapshot
// cannot trigger a recursive host/system resolver lookup before DNS starts.
type ResolverEndpoint struct {
	Address   netip.Addr `json:"address"`
	Port      uint16     `json:"port"`
	Transport string     `json:"transport"`
}

// ResolverConfig is an immutable revision. The full, canonically ordered
// endpoint list binds a Gateway DNS RPC to exactly the configuration the
// scheduler observed; a changed, absent, or retired revision fails closed.
type ResolverIPsecPath struct {
	ConnectionID          string `json:"connection_id"`
	ConfigurationRevision int64  `json:"configuration_revision"`
	SourceAddress         string `json:"source_address"`
}

func (p *ResolverIPsecPath) valid() bool {
	if p == nil {
		return true
	}
	source, err := netip.ParseAddr(p.SourceAddress)
	connection, connectionErr := uuid.Parse(p.ConnectionID)
	return connectionErr == nil && connection != uuid.Nil && p.ConfigurationRevision > 0 && err == nil && source.Is4() && source.IsPrivate()
}
func sameIPsecPath(a, b *ResolverIPsecPath) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

type ResolverConfig struct {
	ResolverKind    string             `json:"resolver_kind,omitempty"`
	IPsecPath       *ResolverIPsecPath `json:"ipsec_path,omitempty"`
	ID              string             `json:"id"`
	Version         int64              `json:"version"`
	ProfileID       string             `json:"profile_id"`
	ProfileName     string             `json:"profile_name"`
	ProfileProvider string             `json:"profile_provider"`
	MatchedSuffix   string             `json:"matched_suffix"`
	Endpoints       []ResolverEndpoint `json:"endpoints"`
	StaticRecords   []StaticRecord     `json:"static_records,omitempty"`
}

func (c ResolverConfig) valid() bool {
	if c.ResolverKind != "" && c.ResolverKind != "static_cname" {
		return false
	}
	if c.ResolverKind == "static_cname" && (len(c.StaticRecords) == 0 || len(c.Endpoints) == 0 || c.IPsecPath != nil) {
		return false
	}
	if len(c.StaticRecords) > 0 {
		if len(c.Endpoints) > 3 {
			return false
		}
		seen := map[netip.Addr]bool{}
		for _, endpoint := range c.Endpoints {
			if !fqdn.PublicResolverIPv4(endpoint.Address) || endpoint.Port != 53 || (endpoint.Transport != "udp" && endpoint.Transport != "tcp") || seen[endpoint.Address] {
				return false
			}
			seen[endpoint.Address] = true
		}
		// The scheduler still resolves only immutable local records. These endpoints
		// authorize gateway DNS completion, never dynamic application generations.
		return c.ID != "" && c.Version > 0 && c.ProfileID != "" && c.IPsecPath == nil && validStaticRecords(c.StaticRecords) && c.MatchedSuffix != ""
	}
	if !c.IPsecPath.valid() || c.ID == "" || c.Version < 1 || len(c.Endpoints) == 0 || len(c.Endpoints) > 8 {
		return false
	}
	for _, endpoint := range c.Endpoints {
		if c.IPsecPath != nil && (!endpoint.Address.Is4() || endpoint.Port != 53) {
			return false
		}
		if !endpoint.Address.IsValid() || endpoint.Address.IsUnspecified() || endpoint.Address.IsLoopback() || endpoint.Address.IsMulticast() || endpoint.Address.IsLinkLocalUnicast() || endpoint.Port == 0 || (endpoint.Transport != "udp" && endpoint.Transport != "tcp") {
			return false
		}
	}
	return true
}

// ResolverProfile is an immutable DNS authority inside one resolver-context
// revision. Explicit suffix profiles never fall back to another profile. A
// LegacyDefault is created only by migration/legacy API compatibility.
type ResolverProfile struct {
	IPsecPath     *ResolverIPsecPath `json:"ipsec_path,omitempty"`
	ID            string             `json:"id"`
	Name          string             `json:"name"`
	Provider      string             `json:"provider"`
	ZoneSuffixes  []string           `json:"zone_suffixes"`
	Endpoints     []ResolverEndpoint `json:"endpoints"`
	StaticRecords []StaticRecord     `json:"static_records,omitempty"`
	LegacyDefault bool               `json:"legacy_default"`
}

func selectResolverProfile(hostname string, profiles []ResolverProfile) (ResolverProfile, string, error) {
	hostname = dnsName(hostname)
	if hostname == "" {
		return ResolverProfile{}, "", ErrNoMatchingProfile
	}
	var selected ResolverProfile
	matched, found := "", false
	var legacy *ResolverProfile
	seen := map[string]string{}
	for i := range profiles {
		profile := profiles[i]
		if profile.LegacyDefault {
			if legacy != nil {
				return ResolverProfile{}, "", ErrDisagreement
			}
			copy := profile
			legacy = &copy
		}
		for _, raw := range profile.ZoneSuffixes {
			suffix := dnsName(raw)
			if suffix == "" {
				return ResolverProfile{}, "", ErrDisagreement
			}
			if owner, exists := seen[suffix]; exists && owner != profile.ID {
				return ResolverProfile{}, "", ErrDisagreement
			}
			seen[suffix] = profile.ID
			if hostname != suffix && !strings.HasSuffix(hostname, "."+suffix) {
				continue
			}
			if !found || len(suffix) > len(matched) {
				selected, matched, found = profile, suffix, true
			} else if len(suffix) == len(matched) && profile.ID != selected.ID {
				return ResolverProfile{}, "", ErrDisagreement
			}
		}
	}
	if found {
		return selected, matched, nil
	}
	if legacy != nil {
		return *legacy, "", nil
	}
	return ResolverProfile{}, "", ErrNoMatchingProfile
}

type Status string

const (
	StatusNoError  Status = "NOERROR"
	StatusNXDOMAIN Status = "NXDOMAIN"
	StatusSERVFAIL Status = "SERVFAIL"
)

type RecordType string

const (
	TypeA     RecordType = "A"
	TypeAAAA  RecordType = "AAAA"
	TypeCNAME RecordType = "CNAME"
)

// Record is an already parsed DNS answer. Name and Target are DNS names; Address
// is used only by A/AAAA records. The context adapter is responsible for retaining
// DNSSEC/transport details if its resolver provides them.
type Record struct {
	Name    string
	Type    RecordType
	Address netip.Addr
	Target  string
	TTL     time.Duration
}

// Response is one answer from one resolver in the selected context. More than one
// response is permitted for HA, but they must resolve to the same canonical result.
type Response struct {
	Status  Status
	Records []Record
}

// Resolver is implemented by the Site/Gateway resolver transport. It returns all
// authoritative attempts used for this refresh; returning an error represents a
// timeout or transport failure. It must not silently fall back to a public resolver.
type Resolver interface {
	Lookup(context.Context, Context, string) ([]Response, error)
}

type State string

const (
	StateResolving State = "resolving"
	StateHealthy   State = "healthy"
	StateStale     State = "stale"
	StateNXDOMAIN  State = "nxdomain"
	StateFailed    State = "failed"
)

// Generation is immutable after publication. Addresses are canonical sorted and
// deduplicated, and all are /32 or /128 candidates for the later compiler lane.
type Generation struct {
	ID         uint64
	Hostname   string
	Context    Context
	Addresses  []netip.Addr
	TTL        time.Duration
	RefreshAt  time.Time
	ResolvedAt time.Time
	// Dropped (FQDN-UX-1 D1) are the answers the AnswerPolicy refused while the rest were published.
	// Diagnostic only; never an authorization source.
	Dropped []netip.Addr
}

// WithdrawalCause is stable input for the persistence adapter. A withdrawal
// replaces, rather than supplements, the active generation in one transaction.
type WithdrawalCause string

const (
	WithdrawalNXDOMAIN       WithdrawalCause = "nxdomain"
	WithdrawalSERVFAIL       WithdrawalCause = "servfail"
	WithdrawalTimeout        WithdrawalCause = "timeout"
	WithdrawalDisagreement   WithdrawalCause = "disagreement"
	WithdrawalOverflow       WithdrawalCause = "overflow"
	WithdrawalLastGoodExpiry WithdrawalCause = "last_good_expired"
	WithdrawalInvalidAnswer  WithdrawalCause = "invalid_answer"
	WithdrawalUnboundContext WithdrawalCause = "unbound_context"
	// WithdrawalOutsideApprovedRanges (FQDN-UX-1 D1) is persisted as the failure_code of a withdrawn row
	// whose answer rows are the dropped addresses.
	WithdrawalOutsideApprovedRanges WithdrawalCause = "outside_approved_ranges"
)

// Withdrawal is the atomic removal instruction for a formerly active
// generation. PreviousGenerationID is zero when no generation was published.
// LastGood is intentionally not part of this instruction: it is diagnostics
// only and must never be persisted as an authorization source.
type Withdrawal struct {
	Cause                WithdrawalCause
	At                   time.Time
	PreviousGenerationID uint64
}

func (g Generation) clone() Generation {
	g.Addresses = append([]netip.Addr(nil), g.Addresses...)
	g.Dropped = append([]netip.Addr(nil), g.Dropped...)
	return g
}

// Snapshot is the lifecycle projection for policy compilation and diagnostics.
// Active is nil for every failure condition; Withdrawal is the corresponding
// atomic removal instruction. LastGood is diagnostic only and never authorizes
// new traffic.
type Snapshot struct {
	State       State
	Active      *Generation
	LastGood    *Generation
	LastRefresh time.Time
	LastGoodAt  time.Time
	Failure     error
	Withdrawal  *Withdrawal
	// Dropped (FQDN-UX-1 D1) lists the answers refused by the AnswerPolicy in this refresh.
	Dropped []netip.Addr
}

func (s Snapshot) clone() Snapshot {
	if s.Active != nil {
		g := s.Active.clone()
		s.Active = &g
	}
	if s.LastGood != nil {
		g := s.LastGood.clone()
		s.LastGood = &g
	}
	if s.Withdrawal != nil {
		w := *s.Withdrawal
		s.Withdrawal = &w
	}
	s.Dropped = append([]netip.Addr(nil), s.Dropped...)
	return s
}

// Lifecycle serializes publication of bounded immutable answer generations.
// A refresh failure always withdraws Active immediately (D4). LastGood is retained
// for no longer than LastGoodMaxAge solely to report the honest stale state.
type Lifecycle struct {
	mu   sync.RWMutex
	next uint64
	s    Snapshot
}

func (l *Lifecycle) Snapshot(now time.Time) Snapshot {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.expireLastGood(now)
	return l.s.clone()
}

// Refresh resolves hostname only through ctx and atomically publishes either a
// complete new generation or a withdrawn failure state. A partial answer is never
// published. The returned snapshot is safe for callers to retain.
func (l *Lifecycle) Refresh(ctx context.Context, now time.Time, r Resolver, resolverContext Context, hostname string) Snapshot {
	return l.RefreshWithPolicy(ctx, now, r, resolverContext, hostname, nil)
}

// RefreshWithPolicy is Refresh with the FQDN-UX-1 D1 answer filter applied to the canonical answer set. A
// nil policy filters nothing (the compiler still re-checks every answer it compiles).
func (l *Lifecycle) RefreshWithPolicy(ctx context.Context, now time.Time, r Resolver, resolverContext Context, hostname string, policy *AnswerPolicy) Snapshot {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.expireLastGood(now)
	l.s.LastRefresh = now
	l.s.Dropped = nil
	if !resolverContext.valid() || r == nil {
		l.withdraw(now, ErrUnboundContext)
		return l.s.clone()
	}
	responses, err := r.Lookup(ctx, resolverContext, hostname)
	if err != nil {
		// Keep the transport error's identity (%w twice) so grace (D12) can tell a timeout from a
		// configuration or integrity failure.
		l.withdraw(now, fmt.Errorf("%w: %w", ErrTimeout, err))
		return l.s.clone()
	}
	result, err := canonical(hostname, responses)
	if err != nil {
		l.withdraw(now, err)
		return l.s.clone()
	}
	accepted, dropped := policy.Filter(result.addresses)
	if len(accepted) == 0 {
		l.withdraw(now, ErrOutsideApprovedRanges)
		l.s.Dropped = dropped
		return l.s.clone()
	}
	result.addresses = accepted
	l.next++
	g := Generation{
		ID: l.next, Hostname: hostname, Context: resolverContext,
		Addresses: result.addresses, TTL: jitteredTTL(hostname, result.ttl), ResolvedAt: now,
	}
	g.RefreshAt = now.Add(g.TTL * RefreshAt / 100)
	g.Dropped = dropped
	l.s = Snapshot{State: StateHealthy, Active: &g, LastGood: &g, LastRefresh: now, LastGoodAt: now, Dropped: dropped}
	return l.s.clone()
}

func (l *Lifecycle) withdraw(now time.Time, err error) {
	previousGenerationID := uint64(0)
	if l.s.Active != nil {
		previousGenerationID = l.s.Active.ID
	}
	l.s.Active = nil
	l.s.Failure = err
	l.s.Withdrawal = &Withdrawal{Cause: withdrawalCause(err), At: now, PreviousGenerationID: previousGenerationID}
	// NXDOMAIN is a distinct, operator-visible terminal answer even while the
	// previous generation remains available as bounded diagnostic history.
	if errors.Is(err, ErrNXDOMAIN) {
		l.s.State = StateNXDOMAIN
		return
	}
	if l.s.LastGood != nil && now.Sub(l.s.LastGoodAt) <= LastGoodMaxAge {
		l.s.State = StateStale
	} else {
		l.s.LastGood = nil
		l.s.LastGoodAt = time.Time{}
		l.s.State = StateFailed
	}
}

func (l *Lifecycle) expireLastGood(now time.Time) {
	if l.s.LastGood != nil && now.Sub(l.s.LastGoodAt) > LastGoodMaxAge {
		previousGenerationID := l.s.LastGood.ID
		if l.s.Active != nil {
			previousGenerationID = l.s.Active.ID
		}
		l.s.Active = nil
		l.s.LastGood = nil
		l.s.LastGoodAt = time.Time{}
		l.s.Failure = ErrLastGoodExpired
		l.s.Withdrawal = &Withdrawal{Cause: WithdrawalLastGoodExpiry, At: now, PreviousGenerationID: previousGenerationID}
		if l.s.State == StateHealthy || l.s.State == StateStale {
			l.s.State = StateFailed
		}
	}
}

// graceEligible is the FQDN-UX-1 D12 / F2 classification, decided from the lifecycle error itself and
// never from the persisted cause (d4Cause folds an empty answer into SERVFAIL). Only a resolver timeout
// (including a gateway that did not answer or is disconnected) or SERVFAIL keeps the last good answers
// for the bounded grace. NXDOMAIN, an empty or invalid answer, a disagreement, a configuration or
// integrity failure, and an all-dropped answer apply at once.
func graceEligible(err error) bool {
	if err == nil {
		return false
	}
	for _, never := range []error{ErrUnboundContext, ErrNXDOMAIN, ErrDisagreement, ErrAnswerOverflow, ErrCNAMEChain, ErrNoUsableAddresses, ErrOutsideApprovedRanges, ErrNoMatchingProfile,
		ErrGatewayDNSRPCVersion, ErrGatewayDNSRPCIdentity, ErrGatewayDNSRPCStale, ErrGatewayDNSRPCReplay, ErrGatewayDNSRPCLimit, ErrGatewayDNSRPCMalformed} {
		if errors.Is(err, never) {
			return false
		}
	}
	return errors.Is(err, ErrTimeout) || errors.Is(err, ErrSERVFAIL)
}

func withdrawalCause(err error) WithdrawalCause {
	switch {
	case errors.Is(err, ErrNXDOMAIN):
		return WithdrawalNXDOMAIN
	case errors.Is(err, ErrSERVFAIL):
		return WithdrawalSERVFAIL
	case errors.Is(err, ErrTimeout):
		return WithdrawalTimeout
	case errors.Is(err, ErrDisagreement):
		return WithdrawalDisagreement
	case errors.Is(err, ErrAnswerOverflow):
		return WithdrawalOverflow
	case errors.Is(err, ErrOutsideApprovedRanges):
		return WithdrawalOutsideApprovedRanges
	case errors.Is(err, ErrUnboundContext):
		return WithdrawalUnboundContext
	default:
		return WithdrawalInvalidAnswer
	}
}

type canonicalResult struct {
	addresses []netip.Addr
	ttl       time.Duration
}

func canonical(hostname string, responses []Response) (canonicalResult, error) {
	if len(responses) == 0 {
		return canonicalResult{}, ErrTimeout
	}
	var first canonicalResult
	for i, response := range responses {
		result, err := resolveResponse(hostname, response)
		if err != nil {
			return canonicalResult{}, err
		}
		if i > 0 && !sameResult(first, result) {
			return canonicalResult{}, ErrDisagreement
		}
		first = result
	}
	return first, nil
}

func resolveResponse(hostname string, response Response) (canonicalResult, error) {
	switch response.Status {
	case StatusNXDOMAIN:
		return canonicalResult{}, ErrNXDOMAIN
	case StatusSERVFAIL:
		return canonicalResult{}, ErrSERVFAIL
	case StatusNoError:
	default:
		return canonicalResult{}, fmt.Errorf("%w: response status %q", ErrSERVFAIL, response.Status)
	}
	byName := make(map[string][]Record)
	for _, r := range response.Records {
		byName[dnsName(r.Name)] = append(byName[dnsName(r.Name)], r)
	}
	name := dnsName(hostname)
	if name == "" {
		return canonicalResult{}, ErrNoUsableAddresses
	}
	minTTL := MaxTTL
	seenNames := map[string]bool{}
	for depth := 0; ; depth++ {
		if seenNames[name] {
			return canonicalResult{}, ErrCNAMEChain
		}
		seenNames[name] = true
		records := byName[name]
		var cnames []Record
		var addresses []Record
		for _, r := range records {
			switch r.Type {
			case TypeCNAME:
				cnames = append(cnames, r)
			case TypeA, TypeAAAA:
				addresses = append(addresses, r)
			}
		}
		if len(cnames) > 0 {
			if len(cnames) != 1 || len(addresses) != 0 || depth >= MaxCNAMEDepth {
				return canonicalResult{}, ErrCNAMEChain
			}
			if cnames[0].TTL < minTTL {
				minTTL = cnames[0].TTL
			}
			next := dnsName(cnames[0].Target)
			if next == "" {
				return canonicalResult{}, ErrCNAMEChain
			}
			name = next
			continue
		}
		// A and AAAA are independently useful, but each family is all-or-
		// nothing. Silently dropping one prohibited or malformed answer would
		// publish a corrupted partial family; a valid sibling family may still
		// be used.
		var aRecords, aaaaRecords []Record
		for _, r := range addresses {
			if r.Type == TypeA {
				aRecords = append(aRecords, r)
			} else {
				aaaaRecords = append(aaaaRecords, r)
			}
		}
		set := map[netip.Addr]bool{}
		for _, family := range [][]Record{aRecords, aaaaRecords} {
			invalid := false
			for _, r := range family {
				if !r.Address.IsValid() || (r.Type == TypeA && !r.Address.Is4()) || (r.Type == TypeAAAA && !r.Address.Is6()) || prohibited(r.Address.Unmap()) {
					invalid = true
					break
				}
			}
			if invalid {
				continue
			}
			for _, r := range family {
				if r.TTL < minTTL {
					minTTL = r.TTL
				}
				set[r.Address.Unmap()] = true
			}
		}
		if len(set) == 0 {
			return canonicalResult{}, ErrNoUsableAddresses
		}
		if len(set) > MaxAnswers {
			return canonicalResult{}, ErrAnswerOverflow
		}
		out := make([]netip.Addr, 0, len(set))
		for a := range set {
			out = append(out, a)
		}
		sort.Slice(out, func(i, j int) bool { return out[i].Compare(out[j]) < 0 })
		return canonicalResult{addresses: out, ttl: clampTTL(minTTL)}, nil
	}
}

func sameResult(a, b canonicalResult) bool {
	if a.ttl != b.ttl || len(a.addresses) != len(b.addresses) {
		return false
	}
	for i := range a.addresses {
		if a.addresses[i] != b.addresses[i] {
			return false
		}
	}
	return true
}

func dnsName(s string) string { return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".") }

func clampTTL(ttl time.Duration) time.Duration {
	if ttl < MinTTL {
		return MinTTL
	}
	if ttl > MaxTTL {
		return MaxTTL
	}
	return ttl
}

// jitteredTTL uses a stable hash rather than randomness: identical resolver input
// yields identical scheduling, while separate names spread refresh load by ±10%.
func jitteredTTL(hostname string, ttl time.Duration) time.Duration {
	sum := sha256.Sum256([]byte(hostname))
	v := binary.BigEndian.Uint16(sum[:2])
	factor := 0.9 + float64(v)/65535*0.2
	return clampTTL(time.Duration(float64(ttl) * factor))
}

var (
	publicIPv6       = netip.MustParsePrefix("2000::/3")
	metadataIPv4     = netip.MustParseAddr("100.100.100.200")
	metadataIPv6     = netip.MustParseAddr("fd00:ec2::254")
	nonPublicIPv6Net = []netip.Prefix{
		netip.MustParsePrefix("2001::/23"),     // IETF protocol assignments
		netip.MustParsePrefix("2001:2::/48"),   // benchmarking
		netip.MustParsePrefix("2001:10::/28"),  // ORCHID
		netip.MustParsePrefix("2001:20::/28"),  // ORCHIDv2
		netip.MustParsePrefix("2001:db8::/32"), // documentation
		netip.MustParsePrefix("2002::/16"),     // deprecated 6to4
		netip.MustParsePrefix("3ffe::/16"),     // deprecated 6bone
	}
	nonPublicIPv4Net = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("100.64.0.0/10"), // shared CGNAT space
		netip.MustParsePrefix("192.0.0.0/24"),
		netip.MustParsePrefix("192.0.2.0/24"), // documentation
		netip.MustParsePrefix("192.88.99.0/24"),
		netip.MustParsePrefix("198.18.0.0/15"),   // benchmarking
		netip.MustParsePrefix("198.51.100.0/24"), // documentation
		netip.MustParsePrefix("203.0.113.0/24"),  // documentation
		netip.MustParsePrefix("240.0.0.0/4"),
	}
)

// prohibited is deliberately an allow-list: the selected resolver may return
// only public addresses or RFC1918/ULA private addresses.  Global-unicast on
// its own is too broad (for example it includes CGNAT and benchmarking space).
func prohibited(addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsValid() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsMulticast() || addr.IsUnspecified() {
		return true
	}
	if addr.IsPrivate() {
		// fd00:ec2::254 is AWS's IPv6 instance-metadata endpoint. It is ULA,
		// so it needs an explicit exception to the otherwise permitted ULA rule.
		return addr == metadataIPv6
	}
	if addr.Is4() {
		if addr == metadataIPv4 || !addr.IsGlobalUnicast() {
			return true
		}
		for _, prefix := range nonPublicIPv4Net {
			if prefix.Contains(addr) {
				return true
			}
		}
		return false
	}
	// Native public IPv6 is the IANA global-unicast allocation, except the
	// explicitly non-public documentation range. Everything else outside the
	// explicit ULA exception above is withheld fail closed.
	if !publicIPv6.Contains(addr) {
		return true
	}
	for _, prefix := range nonPublicIPv6Net {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}
