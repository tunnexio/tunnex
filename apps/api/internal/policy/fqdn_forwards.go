package policy

import (
	"context"
	"net/netip"
	"sort"

	"github.com/google/uuid"

	"github.com/tunnexio/tunnex/apps/api/internal/policyspec"
	"github.com/tunnexio/tunnex/apps/api/internal/sites"
)

// DeviceFQDNForwards projects the resolver dependencies and private DNS scopes authorized
// for one active device. The caller owns device authentication; the routed-
// ranges HTTP handler validates active ownership through nodes.DeviceDial before
// invoking this method.
//
// The projection is derived from the same canonical snapshot as enforcement.
// Explicit user/group DNS grants also project active same-gateway private profiles.
// This requires no FQDN application licence or parent resource. Neither path
// persists a synthetic rule; withdrawing its authority withdraws the forward.
func (s *Service) DeviceFQDNForwards(ctx context.Context, orgID, deviceID uuid.UUID, routedRanges []string) ([]policyspec.DNSForward, error) {
	snapshot, err := s.BuildSnapshot(ctx, orgID)
	if err != nil {
		return nil, err
	}
	prefixes := make([]netip.Prefix, 0, len(routedRanges))
	for _, raw := range routedRanges {
		if prefix, parseErr := netip.ParsePrefix(raw); parseErr == nil {
			prefixes = append(prefixes, prefix.Masked())
		}
	}
	private, err := s.devicePrivateDNSForwards(ctx, orgID, deviceID)
	if err != nil {
		return nil, err
	}
	var joined []sites.DNSForward
	for _, group := range [][]policyspec.DNSForward{deviceFQDNForwardsFromSnapshot(snapshot, deviceID, prefixes), private} {
		for _, forward := range group {
			joined = append(joined, sites.DNSForward{Domain: forward.Domain, ResolverIP: forward.ResolverIP})
		}
	}
	out := []policyspec.DNSForward{}
	for _, forward := range sites.MergeResolverForwardsFailClosed(joined) {
		out = append(out, policyspec.DNSForward{Domain: forward.Domain, ResolverIP: forward.ResolverIP})
	}
	return out, nil
}

// deviceFQDNForwardsFromSnapshot is the pure per-device projection. Source
// matching mirrors Compile: user/group/agent/agent-group parents authorize only
// their matching active device. Site/CIDR sources never become desktop resolver
// state. Exact-suffix authority conflicts are withheld instead of depending on
// rule or database order.
func deviceFQDNForwardsFromSnapshot(snapshot Snapshot, deviceID uuid.UUID, routedPrefixes []netip.Prefix) []policyspec.DNSForward {
	if snapshot.Mode == ModeOff || !snapshot.FQDNResourcesLicensed || !snapshot.FQDNResourcesEnabled || deviceID == uuid.Nil {
		return []policyspec.DNSForward{}
	}
	snapshot = withApprovedFQDNAnswers(snapshot) // D1: a refused generation delivers no zone either

	var device Device
	foundDevice := false
	for _, candidate := range snapshot.Devices {
		if candidate.ID != deviceID || candidate.AssignedIP == "" {
			continue
		}
		if foundDevice { // ambiguous compiler input is never last-write-wins
			return []policyspec.DNSForward{}
		}
		device, foundDevice = candidate, true
	}
	if !foundDevice {
		return []policyspec.DNSForward{}
	}

	ownerGroups := make(map[uuid.UUID]bool)
	for _, membership := range snapshot.Memberships {
		if membership.UserID == device.UserID {
			ownerGroups[membership.GroupID] = true
		}
	}
	agentGroups := make(map[uuid.UUID]bool)
	for _, membership := range snapshot.AgentGroupMemberships {
		if membership.DeviceID == device.ID {
			agentGroups[membership.GroupID] = true
		}
	}

	resources := make(map[uuid.UUID]FQDNResource, len(snapshot.FQDNResources))
	ambiguousResources := make(map[uuid.UUID]bool)
	for _, resource := range snapshot.FQDNResources {
		if _, exists := resources[resource.ID]; exists {
			ambiguousResources[resource.ID] = true
			continue
		}
		resources[resource.ID] = resource
	}
	references := make(map[uuid.UUID]uuid.UUID)
	ambiguousReferences := make(map[uuid.UUID]bool)
	for _, reference := range snapshot.FQDNRuleReferences {
		if reference.PolicyRuleID == uuid.Nil || reference.FQDNResourceID == uuid.Nil {
			ambiguousReferences[reference.PolicyRuleID] = true
			continue
		}
		if _, exists := references[reference.PolicyRuleID]; exists {
			ambiguousReferences[reference.PolicyRuleID] = true
			continue
		}
		references[reference.PolicyRuleID] = reference.FQDNResourceID
	}
	selectedGateways := make(map[[2]uuid.UUID]bool)
	for _, siteNode := range snapshot.SiteNodes {
		if siteNode.SiteID != uuid.Nil && siteNode.NodeID != uuid.Nil {
			selectedGateways[[2]uuid.UUID{siteNode.SiteID, siteNode.NodeID}] = true
		}
	}

	bySuffix := make(map[string]string)
	conflicted := make(map[string]bool)
	for _, rule := range snapshot.Rules {
		if rule.Disabled || rule.DstKind != "fqdn_resource" || !ruleMatchesDevice(rule, device, ownerGroups, agentGroups) {
			continue
		}
		resourceID, referenced := references[rule.ID]
		resource, exists := resources[resourceID]
		if !referenced || ambiguousReferences[rule.ID] || !exists || ambiguousResources[resourceID] || resource.Active == nil {
			continue
		}
		if !selectedGateways[[2]uuid.UUID{resource.Active.SelectedSiteID, resource.Active.SelectedGatewayID}] {
			continue
		}
		_, _, resolvers, active := activeFQDNGeneration(resource)
		if !active {
			continue
		}
		suffix, validSuffix := normalizeResolverMatchSuffix(resource.Active.ResolverMatchSuffix)
		if !validSuffix || suffix == "" {
			continue // a legacy/default resolver has no honest scoped suffix to install
		}
		selected, reachable := selectFirstReachableResolverAddress(resolvers, routedPrefixes)
		if resource.Active.GatewayDNSResolver && resource.Active.ApplicationIPsecPath == nil {
			// FQDN-UX-1 D9: a DNS-records profile is served by the selected gateway's own DNS address, so
			// only a person's device on that gateway can ask it, and only when that gateway also receives
			// the matching DNS permission (the same per-target gate as the compiler emits it under).
			selected, reachable = "", false
			if device.Kind == "human" && device.NodeID == resource.Active.SelectedGatewayID && (rule.SrcKind == "user" || rule.SrcKind == "group" || rule.SrcKind == "") && fqdnUX1Target(snapshot, resource.Active.SelectedGatewayID) && len(resolvers) == 1 {
				selected, reachable = resolvers[0], true
			}
		} else if resource.Active.ApplicationIPsecPath != nil {
			if device.Kind != "human" || device.NodeID != resource.Active.SelectedGatewayID || (rule.SrcKind != "user" && rule.SrcKind != "group" && rule.SrcKind != "") {
				continue
			}
			if len(resolvers) == 1 {
				selected, reachable = resolvers[0], true
			}
		}
		if !reachable {
			continue
		}
		resolver := netip.MustParsePrefix(selected).Addr().String()
		if previous, exists := bySuffix[suffix]; exists && previous != resolver {
			conflicted[suffix] = true
			continue
		}
		bySuffix[suffix] = resolver
	}

	suffixes := make([]string, 0, len(bySuffix))
	for suffix := range bySuffix {
		if !conflicted[suffix] {
			suffixes = append(suffixes, suffix)
		}
	}
	sort.Strings(suffixes)
	out := make([]policyspec.DNSForward, 0, len(suffixes))
	for _, suffix := range suffixes {
		out = append(out, policyspec.DNSForward{Domain: suffix, ResolverIP: bySuffix[suffix]})
	}
	return out
}

func ruleMatchesDevice(rule Rule, device Device, ownerGroups, agentGroups map[uuid.UUID]bool) bool {
	// Sandbox creators are management associations, not legacy policy owners.
	// Explicit sandbox projection is required before any grant can be emitted.
	if device.Kind == "sandbox" {
		return rule.SrcKind == "sandbox" && rule.sandboxProjected && rule.SrcDeviceID == device.ID
	}
	// An agent is its own principal (AI-SEC-1): rules written for the person who
	// enrolled it, or for that person's groups, do not reach it.
	if device.Kind == "agent" && rule.SrcKind != "agent" && rule.SrcKind != "agent_group" {
		return false
	}
	switch rule.SrcKind {
	case "sandbox_terminal":
		return rule.sandboxProjected && device.Kind == "human" && rule.SrcDeviceID == device.ID
	case "agent_group":
		return agentGroups[rule.SrcAgentGroupID]
	case "agent":
		return rule.SrcDeviceID == device.ID
	case "user":
		return rule.SrcUserID == device.UserID
	default:
		return ownerGroups[rule.SrcGroupID]
	}
}

// selectFirstReachableResolverAddress returns the first resolver candidate
// covered by the device's routed prefixes. Candidate order is resolver-profile
// endpoint order and is therefore authoritative: callers must not sort it.
//
// The returned value is a canonical host prefix because the same selection is
// consumed by the policy compiler. Invalid, unusable, or unrouted candidates
// are skipped; no reachable candidate is a fail-closed empty result.
func selectFirstReachableResolverAddress(candidates []string, routedPrefixes []netip.Prefix) (string, bool) {
	for _, raw := range candidates {
		var addr netip.Addr
		if prefix, err := netip.ParsePrefix(raw); err == nil && prefix.Bits() == prefix.Addr().BitLen() {
			addr = prefix.Addr()
		} else if parsed, err := netip.ParseAddr(raw); err == nil {
			addr = parsed
		}
		if !usableResolverAddress(addr) {
			continue
		}
		for _, prefix := range routedPrefixes {
			if prefix.IsValid() && prefix.Contains(addr) {
				return netip.PrefixFrom(addr, addr.BitLen()).String(), true
			}
		}
	}
	return "", false
}
