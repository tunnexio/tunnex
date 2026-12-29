package devices

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/tunnexio/tunnex/apps/api/db/sqlc"
	"github.com/tunnexio/tunnex/apps/api/internal/apierr"
	"github.com/tunnexio/tunnex/apps/api/internal/ipalloc"
)

// RefreshResult is what RefreshStaticConfig answers: the device and the mutable facts of its
// static config. It carries no private key; the server never holds one.
type RefreshResult struct {
	Device sqlc.Device
	Config ModeConfig
}

// RefreshStaticConfig re-issues the mutable facts a fresh static export would bake NOW for this device
// (CLI-ROUTES-1 D1): address(es), endpoint and gateway key, AllowedIPs, DNS, MTU, keepalive. The rules
// are the static branch of Create — the same exportEnrich ranges, the same DNS rule, the same active-hub
// dial, the same MTU choice — so a refreshed device and a newly issued one agree.
//
// It records the issuance snapshot in the same transaction (D2), so needs_reexport turns false once the
// device has been given the current facts; it audits only when the snapshot changed.
//
// Owner only, with no oracle (D3); human WireGuard static devices only (D4).
func (s *Service) RefreshStaticConfig(ctx context.Context, callerID, orgID, deviceID uuid.UUID) (RefreshResult, error) {
	// The ranges and the pool are read outside the device transaction, as Create does. A failure here is
	// an error, never "no ranges": answering pool-only would strip routes from a working device and
	// record an empty snapshot.
	var ranges []string
	hasDNS := false
	if s.exportEnrich != nil {
		r, hd, err := s.exportEnrich(ctx, orgID)
		if err != nil {
			return RefreshResult{}, err
		}
		ranges, hasDNS = r, hd
	}
	ipv6Pool, err := ipalloc.EnsureOrgIPv6Pool(ctx, s.pool, orgID)
	if err != nil {
		return RefreshResult{}, apierr.Conflict("invalid_ipv6_pool", err.Error())
	}

	var result RefreshResult
	err = s.withTx(ctx, func(q *sqlc.Queries) error {
		dev, err := q.GetDeviceForUpdate(ctx, sqlc.GetDeviceForUpdateParams{ID: deviceID, OrgID: orgID})
		if errors.Is(err, pgx.ErrNoRows) {
			return apierr.NotFound("device_not_found", "device not found")
		}
		if err != nil {
			return err
		}
		if dev.UserID != callerID { // the same no-oracle answer as a missing device
			return apierr.NotFound("device_not_found", "device not found")
		}
		switch dev.Status {
		case "active":
		case "pending":
			return apierr.Conflict("device_pending", "this device waits for an administrator to approve it")
		case "revoked":
			return apierr.Conflict("device_revoked", "this device is revoked")
		default:
			return apierr.Conflict("device_not_active", "this device is not active")
		}
		if dev.Kind != "human" || dev.Transport != "wireguard" || dev.ProvisioningMode != "static" {
			return apierr.Conflict("device_not_refreshable", "only a static WireGuard device created for a person can refresh its config")
		}
		org, err := q.GetOrganizationByID(ctx, orgID)
		if err != nil {
			return err
		}
		node, err := q.GetOrgNode(ctx, sqlc.GetOrgNodeParams{ID: dev.NodeID, OrgID: orgID})
		if err != nil || node.Endpoint == "" || node.WgPublicKey == "" {
			return apierr.Conflict("node_not_ready", "the device's gateway is not active or has not reported its endpoint")
		}
		var caps struct {
			EgressIPv6 bool `json:"egress_ipv6"`
		}
		if len(node.Capabilities) > 0 {
			_ = json.Unmarshal(node.Capabilities, &caps)
		}
		full := dev.FullTunnel
		dualStack := false
		if ipv6Pool != "" {
			if full {
				if _, e := netip.ParsePrefix(ipv6Pool); e == nil {
					dualStack = caps.EgressIPv6
				}
			} else {
				dualStack = true
			}
		}

		serverPubKey, endpoint := node.WgPublicKey, node.Endpoint
		if s.dialResolver != nil {
			if ep, pk, derived, derr := s.dialResolver(ctx, orgID, node.ID); derr == nil && derived {
				endpoint, serverPubKey = ep, pk
			}
		}

		assigned := ""
		if dev.AssignedIp != nil {
			assigned = *dev.AssignedIp
		}
		addresses := []string{}
		if assigned != "" {
			addresses = append(addresses, deviceAddressCIDR(assigned))
			if ipv6Pool != "" && (!full || dualStack) {
				if v6, e := ipalloc.IPv6DeviceAddr(ipv6Pool, orgID, assigned); e == nil {
					addresses = append(addresses, v6.String()+"/128")
				}
			}
		}

		allowed := allowedIPsFor(full, dualStack, org.PoolCidr)
		dns := []string{}
		if d := dnsFor(full); d != "" {
			dns = append(dns, d)
		}
		if !full {
			allowed = append(allowed, ranges...)
			if hasDNS {
				if gw, e := ipalloc.GatewayCIDR(org.PoolCidr); e == nil {
					if ip, _, ok := strings.Cut(gw, "/"); ok {
						dns = []string{ip}
					}
				}
			}
		}

		result = RefreshResult{Device: dev, Config: ModeConfig{
			Address: deviceAddressCIDR(assigned), Addresses: addresses, Endpoint: endpoint, PeerPublicKey: serverPubKey,
			AllowedIPs: allowed, DNS: dns,
			MTU: s.selectedGatewayMTU(ctx, orgID, node, endpoint, serverPubKey), PersistentKeepalive: keepalive,
		}}

		// D2: the snapshot follows what was just issued. Same encoding as Create (json of the ranges).
		nodeSnap := pgtype.UUID{Bytes: [16]byte(dev.NodeID), Valid: true}
		if snapshotCurrent(dev, ranges, nodeSnap) {
			return nil
		}
		rj, _ := json.Marshal(ranges)
		if err := q.SetDeviceProvisioning(ctx, sqlc.SetDeviceProvisioningParams{
			ID: dev.ID, ProvisioningMode: "static", ProvisionedRanges: rj, ProvisionedIp: dev.AssignedIp,
			ProvisionedNodeID: nodeSnap,
		}); err != nil {
			return err
		}
		result.Device.ProvisionedRanges = rj
		result.Device.ProvisionedIp = dev.AssignedIp
		result.Device.ProvisionedNodeID = nodeSnap
		return audit(ctx, q, orgID, &callerID, "device.config_refreshed", "device", dev.ID.String(), map[string]any{
			"node_id": dev.NodeID.String(), "ranges": len(ranges),
		})
	})
	if err != nil {
		return RefreshResult{}, err
	}
	return result, nil
}

// snapshotCurrent reports whether the recorded issuance snapshot already equals what is being issued.
func snapshotCurrent(dev sqlc.Device, ranges []string, node pgtype.UUID) bool {
	if dev.ProvisionedNodeID != node {
		return false
	}
	if (dev.ProvisionedIp == nil) != (dev.AssignedIp == nil) ||
		(dev.ProvisionedIp != nil && *dev.ProvisionedIp != *dev.AssignedIp) {
		return false
	}
	if len(dev.ProvisionedRanges) == 0 {
		return false
	}
	var snap []string
	if err := json.Unmarshal(dev.ProvisionedRanges, &snap); err != nil {
		return false
	}
	a, b := slices.Clone(snap), slices.Clone(ranges)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(a, b)
}
