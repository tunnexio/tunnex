package ipsec

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"net/netip"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/tunnexio/tunnex/apps/api/db/sqlc"
)

var ErrRuntimeUnauthorized = errors.New("IPsec runtime identity unavailable")

func (s *ConnectionStore) ConfigureRuntimePolicy(compiler RuntimePolicyCompiler) {
	s.runtimePolicy = compiler
}

type runtimeState struct {
	delivered, cleaned, applied *int64
	cleanup                     *uuid.UUID
}
type runtimeLocked struct {
	connection                     Connection
	state                          runtimeState
	enabled                        bool
	eligible                       bool
	recoveryEligible               bool
	bgpEligible                    bool
	gcpHAEligible                  bool
	azureEligible                  bool
	gcpClassicEligible             bool
	retainedGuardEligible          bool
	azureBGPRecreationEligible     bool
	azureProfileRecreationEligible bool
}

func runtimeRevision(p *int64) int64 {
	if p == nil {
		return 0
	}
	return *p
}

// Caller takes the common range lock before any mutable authority snapshot.
// Certificate rechecks occur on the same gateway tuple used by revoke/renew.
func (s *ConnectionStore) runtimeLock(ctx context.Context, org, id uuid.UUID, principal *RuntimePrincipal) (pgx.Tx, runtimeLocked, error) {
	var out runtimeLocked
	if s == nil || s.pool == nil {
		return nil, out, ErrConnectionUnavailable
	}
	if org == uuid.Nil || id == uuid.Nil {
		return nil, out, ErrConnectionInvalid
	}
	tx, e := s.pool.Begin(ctx)
	if e != nil {
		return nil, out, createError(e)
	}
	fail := func(err error) (pgx.Tx, runtimeLocked, error) { _ = tx.Rollback(ctx); return nil, runtimeLocked{}, err }
	if _, e = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, org.String()); e != nil {
		return fail(createError(e))
	}
	var live uuid.UUID
	e = tx.QueryRow(ctx, `SELECT id FROM organizations WHERE id=$1 AND deleted_at IS NULL FOR UPDATE`, org).Scan(&live)
	if errors.Is(e, pgx.ErrNoRows) {
		return fail(ErrConnectionNotFound)
	}
	if e != nil {
		return fail(createError(e))
	}
	if _, e = tx.Exec(ctx, `UPDATE organizations SET updated_at=updated_at WHERE id=$1`, org); e != nil {
		return fail(createError(e))
	}
	e = tx.QueryRow(ctx, `SELECT enabled FROM ipsec_org_settings WHERE org_id=$1 FOR UPDATE`, org).Scan(&out.enabled)
	if e != nil && !errors.Is(e, pgx.ErrNoRows) {
		return fail(createError(e))
	}
	var site, node uuid.UUID
	e = tx.QueryRow(ctx, `SELECT historical_site_id,historical_gateway_node_id FROM ipsec_connections WHERE org_id=$1 AND id=$2`, org, id).Scan(&site, &node)
	if errors.Is(e, pgx.ErrNoRows) {
		return fail(ErrConnectionNotFound)
	}
	if e != nil {
		return fail(createError(e))
	}
	if principal != nil && (principal.OrgID != org || principal.NodeID != node || principal.CertificateSerial == "") {
		return fail(ErrRuntimeUnauthorized)
	}
	// Historical Site/node may have disappeared only for never-delivered finalized records.
	e = tx.QueryRow(ctx, `SELECT id FROM sites WHERE id=$1 AND org_id=$2 FOR UPDATE`, site, org).Scan(&live)
	if e != nil && !errors.Is(e, pgx.ErrNoRows) {
		return fail(createError(e))
	}
	var status, serial string
	var revoked, reported *time.Time
	var caps []byte
	e = tx.QueryRow(ctx, `SELECT status,cert_serial,revoked_at,policy_reported_at,capabilities FROM nodes WHERE id=$1 AND org_id=$2 AND site_id=$3 FOR UPDATE`, node, org, site).Scan(&status, &serial, &revoked, &reported, &caps)
	if principal != nil && (e != nil || status != "active" || revoked != nil || serial != principal.CertificateSerial) {
		return fail(ErrRuntimeUnauthorized)
	}
	if e != nil && !errors.Is(e, pgx.ErrNoRows) {
		return fail(createError(e))
	}
	var now time.Time
	if e = tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return fail(createError(e))
	}
	out.eligible = gatewayEligibilityReason(status, serial, revoked, reported, caps, now) == "eligible"
	var capability map[string]json.RawMessage
	out.recoveryEligible = out.eligible && json.Unmarshal(caps, &capability) == nil && string(capability["ipsec_recovery_version"]) == "1"
	out.bgpEligible = out.eligible && string(capability["ipsec_bgp_version"]) == "1"
	out.gcpClassicEligible = out.eligible && string(capability["ipsec_gcp_classic_version"]) == "1"
	out.gcpHAEligible = out.bgpEligible && string(capability["ipsec_gcp_ha_version"]) == "1"
	out.azureEligible = out.eligible && string(capability["ipsec_azure_version"]) == "1"
	out.retainedGuardEligible = out.eligible && retainedGuardCapability(caps)
	out.azureBGPRecreationEligible = out.eligible && azureBGPRecreationCapability(caps)
	out.azureProfileRecreationEligible = out.eligible && azureProfileRecreationCapability(caps)
	out.connection, e = scanConnection(tx.QueryRow(ctx, `SELECT `+connectionColumns+` FROM ipsec_connections c WHERE c.org_id=$1 AND c.id=$2 FOR UPDATE`, org, id))
	if e != nil {
		return fail(createError(e))
	}
	e = tx.QueryRow(ctx, `SELECT last_potentially_delivered_revision,last_cleaned_delivery_revision,current_cleanup_id,applied_revision FROM ipsec_runtime_state WHERE connection_id=$1 FOR UPDATE`, id).Scan(&out.state.delivered, &out.state.cleaned, &out.state.cleanup, &out.state.applied)
	if e != nil && !errors.Is(e, pgx.ErrNoRows) {
		return fail(createError(e))
	}
	return tx, out, nil
}
func runtimeConfig(ctx context.Context, tx pgx.Tx, c Connection) (StaticConfig, [2]RuntimeTunnel, error) {
	var profile string
	if err := tx.QueryRow(ctx, `SELECT COALESCE(provider_profile,'') FROM ipsec_connections WHERE id=$1 AND org_id=$2`, c.ID, c.OrgID).Scan(&profile); err != nil {
		return StaticConfig{}, [2]RuntimeTunnel{}, ErrConnectionUnavailable
	}
	cfg := StaticConfig{ProfileID: profile, Mode: "ipv4-static", LocalPrefixes: []string{}, RemotePrefixes: []string{}, Tunnels: []StaticTunnel{}}
	if isBGPProfile(profile) {
		var eligible bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM nodes WHERE id=$1 AND org_id=$2 AND site_id=$3 AND status='active' AND revoked_at IS NULL AND cert_serial<>'' AND capabilities->'ipsec_config_version'='1'::jsonb AND capabilities->'ipsec_bgp_version'='1'::jsonb AND ($4<>'gcp-ha-bgp-ipv4-v1' OR capabilities->'ipsec_gcp_ha_version'='1'::jsonb) AND policy_reported_at BETWEEN clock_timestamp()-interval '90 seconds' AND clock_timestamp())`, c.HistoricalGatewayNodeID, c.OrgID, c.HistoricalSiteID, profile).Scan(&eligible); err != nil {
			return cfg, [2]RuntimeTunnel{}, ErrConnectionUnavailable
		}
		if !eligible {
			return cfg, [2]RuntimeTunnel{}, ErrConnectionIneligible
		}
		cfg.Mode = "ipv4-bgp"
		cfg.BGP = &BGPConfig{}
		b := cfg.BGP
		if err := tx.QueryRow(ctx, `SELECT local_asn,remote_asn,host(router_id),maximum_prefixes FROM ipsec_aws_bgp_configs WHERE connection_id=$1 AND org_id=$2`, c.ID, c.OrgID).Scan(&b.LocalASN, &b.RemoteASN, &b.RouterID, &b.MaximumPrefixes); err != nil {
			return cfg, [2]RuntimeTunnel{}, ErrConnectionUnavailable
		}
	}
	if isAzureProfile(profile) {
		var eligible bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM nodes WHERE id=$1 AND org_id=$2 AND site_id=$3 AND status='active' AND revoked_at IS NULL AND cert_serial<>'' AND capabilities->'ipsec_config_version'='1'::jsonb AND capabilities->'ipsec_azure_version'='1'::jsonb AND policy_reported_at BETWEEN clock_timestamp()-interval '90 seconds' AND clock_timestamp())`, c.HistoricalGatewayNodeID, c.OrgID, c.HistoricalSiteID).Scan(&eligible); err != nil {
			return cfg, [2]RuntimeTunnel{}, ErrConnectionUnavailable
		}
		if !eligible {
			return cfg, [2]RuntimeTunnel{}, ErrConnectionIneligible
		}
	}
	if profile == GCPClassicProfile {
		var eligible bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM nodes WHERE id=$1 AND org_id=$2 AND site_id=$3 AND status='active' AND revoked_at IS NULL AND cert_serial<>'' AND capabilities->'ipsec_config_version'='1'::jsonb AND capabilities->'ipsec_gcp_classic_version'='1'::jsonb AND policy_reported_at BETWEEN clock_timestamp()-interval '90 seconds' AND clock_timestamp())`, c.HistoricalGatewayNodeID, c.OrgID, c.HistoricalSiteID).Scan(&eligible); err != nil {
			return cfg, [2]RuntimeTunnel{}, ErrConnectionUnavailable
		}
		if !eligible {
			return cfg, [2]RuntimeTunnel{}, ErrConnectionIneligible
		}
	}
	var tunnels [2]RuntimeTunnel
	e := tx.QueryRow(ctx, `SELECT host(customer_outside_ipv4) FROM ipsec_aws_static_configs WHERE connection_id=$1 AND org_id=$2`, c.ID, c.OrgID).Scan(&cfg.CustomerOutsideAddress)
	if errors.Is(e, pgx.ErrNoRows) {
		return cfg, tunnels, ErrConnectionIneligible
	}
	if e != nil {
		return cfg, tunnels, createError(e)
	}
	for i, table := range []string{"ipsec_aws_local_prefixes", "ipsec_aws_remote_prefixes"} {
		rows, e := tx.Query(ctx, `SELECT cidr::text FROM `+table+` WHERE connection_id=$1 AND org_id=$2 ORDER BY cidr`, c.ID, c.OrgID)
		if e != nil {
			return cfg, tunnels, createError(e)
		}
		for rows.Next() {
			var p string
			if e = rows.Scan(&p); e != nil {
				rows.Close()
				return cfg, tunnels, createError(e)
			}
			if i == 0 {
				cfg.LocalPrefixes = append(cfg.LocalPrefixes, p)
			} else {
				cfg.RemotePrefixes = append(cfg.RemotePrefixes, p)
			}
		}
		e = rows.Err()
		rows.Close()
		if e != nil {
			return cfg, tunnels, createError(e)
		}
	}
	rows, e := tx.Query(ctx, `SELECT t.tunnel_id,t.slot,s.secret_revision,host(t.aws_outside_ipv4),COALESCE(t.inside_cidr::text,''),COALESCE(host(t.customer_inside_ipv4),''),COALESCE(host(t.aws_inside_ipv4),'') FROM ipsec_aws_tunnel_configs t JOIN ipsec_tunnels s ON s.id=t.tunnel_id AND s.org_id=t.org_id AND s.connection_id=t.connection_id WHERE t.connection_id=$1 AND t.org_id=$2 ORDER BY t.slot FOR UPDATE OF s`, c.ID, c.OrgID)
	if e != nil {
		return cfg, tunnels, createError(e)
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		if n >= 2 {
			return cfg, tunnels, ErrConnectionUnavailable
		}
		t := &tunnels[n]
		if e = rows.Scan(&t.ID, &t.Slot, &t.SecretRevision, &t.OutsideAddress, &t.InsideCIDR, &t.CustomerInsideAddress, &t.CloudInsideAddress); e != nil {
			return cfg, tunnels, createError(e)
		}
		if t.Slot != n+1 || t.SecretRevision <= 0 {
			return cfg, tunnels, ErrConnectionUnavailable
		}
		sum := sha256.Sum256(t.ID[:])
		t.LinkName = "tx" + hex.EncodeToString(sum[:6])
		t.XFRMID = binary.BigEndian.Uint32(sum[:4]) | 0x80000000
		t.ReqID = t.XFRMID
		t.RouteTable = 254
		t.RouteProtocol = 242
		t.RouteMetric = uint32(50000 + t.Slot)
		t.Selected = cfg.BGP == nil && t.Slot == 1
		cfg.Tunnels = append(cfg.Tunnels, StaticTunnel{OutsideAddress: t.OutsideAddress, InsideCIDR: t.InsideCIDR, CustomerInsideAddress: t.CustomerInsideAddress, CloudInsideAddress: t.CloudInsideAddress})
		n++
	}
	if rows.Err() != nil || n != activeTunnelCount(profile) || n == 2 && (tunnels[0].XFRMID == tunnels[1].XFRMID || tunnels[0].LinkName == tunnels[1].LinkName) {
		return cfg, tunnels, ErrConnectionUnavailable
	}
	return cfg, tunnels, nil
}
func (s *ConnectionStore) compileRuntime(ctx context.Context, tx pgx.Tx, c Connection, cfg StaticConfig) (RuntimePolicy, error) {
	if s.runtimePolicy == nil {
		return RuntimePolicy{}, ErrConnectionIneligible
	}
	var fqdnVersion, desktopVersion, desktopFQDNVersion, desktopStaticVersion int
	var compiledAt time.Time
	if e := tx.QueryRow(ctx, `SELECT CASE WHEN status='active' AND revoked_at IS NULL AND cert_serial<>'' AND capabilities->'ipsec_config_version'='1'::jsonb AND policy_reported_at BETWEEN clock_timestamp()-interval '90 seconds' AND clock_timestamp() THEN CASE capabilities->'ipsec_fqdn_policy_version' WHEN '2'::jsonb THEN 2 WHEN '1'::jsonb THEN 1 ELSE 0 END ELSE 0 END, clock_timestamp() FROM nodes WHERE id=$1 AND org_id=$2 AND site_id=$3`, c.HistoricalGatewayNodeID, c.OrgID, c.HistoricalSiteID).Scan(&fqdnVersion, &compiledAt); e != nil {
		return RuntimePolicy{}, ErrConnectionUnavailable
	}
	if err := tx.QueryRow(ctx, `SELECT CASE WHEN capabilities->'ipsec_desktop_transit_version'='1'::jsonb THEN 1 ELSE 0 END, CASE WHEN capabilities->'ipsec_desktop_fqdn_version'='1'::jsonb THEN 1 ELSE 0 END, CASE WHEN capabilities->'ipsec_desktop_static_version'='2'::jsonb AND capabilities->'ipsec_recovery_version'='1'::jsonb AND NOT EXISTS(SELECT 1 FROM ipsec_runtime_deliveries d WHERE d.connection_id=$3 AND d.org_id=$2 AND d.desired_revision=$4 AND d.kind='apply' AND (d.manifest->'recovery_version' IS DISTINCT FROM '1'::jsonb OR d.manifest->'desktop_static_version' IS DISTINCT FROM '1'::jsonb)) THEN 2 ELSE 0 END FROM nodes WHERE id=$1 AND org_id=$2`, c.HistoricalGatewayNodeID, c.OrgID, c.ID, c.DesiredRevision).Scan(&desktopVersion, &desktopFQDNVersion, &desktopStaticVersion); err != nil {
		return RuntimePolicy{}, ErrConnectionUnavailable
	}
	input := RuntimePolicyInput{DesktopStaticVersion: desktopStaticVersion, DesktopFQDNVersion: desktopFQDNVersion, DesktopTransitVersion: desktopVersion, OrgID: c.OrgID, NodeID: c.HistoricalGatewayNodeID, SiteID: c.HistoricalSiteID, ConnectionID: c.ID, Config: cfg, ConfigurationRevision: 1, FQDNPolicyVersion: fqdnVersion, Transaction: tx, CompiledAt: compiledAt}
	policy, e := s.runtimePolicy(ctx, sqlc.New(tx), input)
	if e != nil {
		return RuntimePolicy{}, ErrConnectionUnavailable
	}
	if !runtimeDigest(policy.Hash) || len(policy.Grants)+len(policy.FQDNGrants)+len(policy.DesktopGrants)+2*len(policy.DNSResolverGrants) > 128 {
		return RuntimePolicy{}, ErrConnectionUnavailable
	}
	if !validRuntimeFQDNPolicy(policy, input) {
		return RuntimePolicy{}, ErrConnectionUnavailable
	}
	for _, g := range policy.Grants {
		src, e := netip.ParsePrefix(g.Source)
		if e != nil || src != src.Masked() || !src.Addr().Is4() {
			return RuntimePolicy{}, ErrConnectionUnavailable
		}
		dst, e := netip.ParsePrefix(g.Destination)
		if e != nil || dst != dst.Masked() || !dst.Addr().Is4() {
			return RuntimePolicy{}, ErrConnectionUnavailable
		}
		if g.Protocol != "any" && g.Protocol != "tcp" && g.Protocol != "udp" || g.PortLow > g.PortHigh || (g.Protocol == "any" && (g.PortLow != 0 || g.PortHigh != 0)) {
			return RuntimePolicy{}, ErrConnectionUnavailable
		}
	}
	for _, grant := range policy.DNSResolverGrants {
		source, e := netip.ParseAddr(grant.SourceAddress)
		if e != nil || !source.Is4() {
			return RuntimePolicy{}, ErrConnectionUnavailable
		}
		resolver, e := netip.ParseAddr(grant.ResolverAddress)
		if e != nil || !resolver.Is4() {
			return RuntimePolicy{}, ErrConnectionUnavailable
		}
		if grant.ConnectionID != c.ID.String() || grant.ConfigurationRevision != 1 || grant.ContextConfigVersion < 1 {
			return RuntimePolicy{}, ErrConnectionUnavailable
		}
		if id, e := uuid.Parse(grant.ContextConfigID); e != nil || id == uuid.Nil {
			return RuntimePolicy{}, ErrConnectionUnavailable
		}
		if id, e := uuid.Parse(grant.ProfileID); e != nil || id == uuid.Nil {
			return RuntimePolicy{}, ErrConnectionUnavailable
		}
	}
	if policy.Grants == nil {
		policy.Grants = []RuntimeGrant{}
	}
	policy.SelectedFQDNVersion = fqdnVersion
	policy.SelectedDesktopFQDNVersion = desktopFQDNVersion
	policy.SelectedDesktopTransitVersion = desktopVersion
	policy.SelectedDesktopStaticVersion = desktopStaticVersion
	return policy, nil
}
func runtimeDigest(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, e := hex.DecodeString(s)
	return e == nil && s == strings.ToLower(s)
}
func runtimeManifest(c Connection, cfg StaticConfig, tunnels [2]RuntimeTunnel) RuntimeManifest {
	m := RuntimeManifest{OrgID: c.OrgID, NodeID: c.HistoricalGatewayNodeID, SiteID: c.HistoricalSiteID, ConnectionID: c.ID, DesiredRevision: c.DesiredRevision, ConfigurationRevision: 1, ProfileID: providerProfile(cfg), CustomerOutsideAddress: cfg.CustomerOutsideAddress, LocalPrefixes: cfg.LocalPrefixes, RemotePrefixes: cfg.RemotePrefixes, Tunnels: tunnels}
	if activeTunnelCount(cfg.ProfileID) == 1 {
		v, n := 1, 1
		m.TransportVersion = &v
		m.TunnelCount = &n
	}
	if cfg.BGP != nil {
		v := 1
		if cfg.ProfileID == GCPHAProfile {
			v = 2
		}
		if azureBGP(cfg.ProfileID) {
			v = 3
		}
		b := *cfg.BGP
		m.BGP = &b
		m.BGPVersion = &v
	}
	return m
}
func runtimeHash(v any) ([]byte, string) {
	raw, _ := json.Marshal(v)
	sum := sha256.Sum256(raw)
	return raw, hex.EncodeToString(sum[:])
}
func runtimeAudit(ctx context.Context, tx pgx.Tx, org uuid.UUID, actor *uuid.UUID, id uuid.UUID, action string, revision int64) error {
	metadata, _ := json.Marshal(struct {
		Revision int64 `json:"revision"`
	}{revision})
	// SMOKE-FIX-1 F5: a runtime report has no person behind it; name the gateway as the actor.
	var system *string
	if actor == nil {
		gateway := "gateway"
		system = &gateway
	}
	_, e := tx.Exec(ctx, `INSERT INTO audit_logs(org_id,actor_user_id,actor_system,action,target_type,target_id,metadata) VALUES($1,$2,$3,$4,'ipsec_connection',$5,$6)`, org, actor, system, action, id.String(), metadata)
	if e != nil {
		return ErrConnectionUnavailable
	}
	return nil
}
func (s *ConnectionStore) SetIntent(ctx context.Context, org, actor, id uuid.UUID, revision int64, intent string) (Connection, error) {
	if intent != "enabled" && intent != "disabled" {
		return Connection{}, ErrConnectionInvalid
	}
	return s.changeIntent(ctx, org, actor, id, revision, intent)
}
func (s *ConnectionStore) changeIntent(ctx context.Context, org, actor, id uuid.UUID, revision int64, intent string) (Connection, error) {
	if actor == uuid.Nil || revision <= 0 || revision == math.MaxInt64 {
		return Connection{}, ErrConnectionInvalid
	}
	tx, locked, e := s.runtimeLock(ctx, org, id, nil)
	if e != nil {
		return Connection{}, e
	}
	defer tx.Rollback(ctx)
	c := locked.connection
	if c.DesiredRevision != revision || c.DesiredIntent == "deleted" || c.DesiredIntent == intent {
		return Connection{}, ErrConnectionConflict
	}
	// Preserve the first successful native cleanup identity until its exact ACK
	// commits. Superseding it could strand a retained journal after ACK loss.
	if intent == "deleted" && locked.state.cleanup != nil {
		return Connection{}, ErrCleanupInProgress
	}
	if intent == "enabled" {
		if !locked.enabled || !locked.eligible || locked.state.cleanup != nil {
			return Connection{}, ErrConnectionIneligible
		}
		cfg, tunnels, e := runtimeConfig(ctx, tx, c)
		if e != nil {
			return Connection{}, e
		}
		next := c
		next.DesiredRevision++
		manifest := runtimeManifest(next, cfg, tunnels)
		if e = attachStaticRecreation(ctx, tx, &manifest); e != nil {
			return Connection{}, e
		}
		if !locked.recreationEligible(manifest) {
			return Connection{}, ErrConnectionIneligible
		}
		if e = runtimeCapacity(ctx, tx, next, manifest); e != nil {
			return Connection{}, e
		}
		if _, e = s.compileRuntime(ctx, tx, c, cfg); e != nil {
			return Connection{}, e
		}
	}
	owed := runtimeRevision(locked.state.delivered) > runtimeRevision(locked.state.cleaned)
	if intent == "deleted" && !owed {
		if e = finalizeRuntime(ctx, tx, c, true); e != nil {
			return Connection{}, e
		}
	} else {
		_, e = tx.Exec(ctx, `UPDATE ipsec_connections SET desired_intent=$3,desired_revision=desired_revision+1,deleted_at=CASE WHEN $3='deleted' THEN now() ELSE NULL END WHERE org_id=$1 AND id=$2`, org, id, intent)
		if e != nil {
			return Connection{}, createError(e)
		}
		if intent != "enabled" && owed {
			if e = createCleanup(ctx, tx, c, revision+1, runtimeRevision(locked.state.delivered)); e != nil {
				return Connection{}, e
			}
		}
	}
	action := "ipsec.intent_changed"
	if intent == "deleted" {
		action = "ipsec.connection_deleted"
	}
	if e = runtimeAudit(ctx, tx, org, &actor, id, action, revision+1); e != nil {
		return Connection{}, e
	}
	result, e := scanConnection(tx.QueryRow(ctx, `SELECT `+connectionColumns+` FROM ipsec_connections c WHERE c.org_id=$1 AND c.id=$2`, org, id))
	if e != nil {
		return Connection{}, createError(e)
	}
	if e = tx.Commit(ctx); e != nil {
		return Connection{}, createError(e)
	}
	return result, nil
}
func finalizeRuntime(ctx context.Context, tx pgx.Tx, c Connection, advance bool) error {
	if e := removeProvider(ctx, tx, c.OrgID, c.ID); e != nil {
		return e
	}
	delta := 0
	if advance {
		delta = 1
	}
	_, e := tx.Exec(ctx, `UPDATE ipsec_connections SET desired_intent='deleted',desired_revision=desired_revision+$3,deleted_at=coalesce(deleted_at,now()),finalized_at=now(),site_id=NULL,gateway_node_id=NULL WHERE org_id=$1 AND id=$2`, c.OrgID, c.ID, delta)
	if e != nil {
		return createError(e)
	}
	for _, table := range []string{"ipsec_tunnel_secrets", "ipsec_tunnels"} {
		if _, e = tx.Exec(ctx, `DELETE FROM `+table+` WHERE org_id=$1 AND connection_id=$2`, c.OrgID, c.ID); e != nil {
			return createError(e)
		}
	}
	return nil
}
func scanDelivery(row pgx.Row) (RuntimeDelivery, []RuntimeDelivery, error) {
	var d RuntimeDelivery
	var raw, lineage []byte
	var covers *int64
	e := row.Scan(&d.ID, &d.DesiredRevision, &d.Kind, &d.OwnershipDigest, &covers, &raw, &lineage)
	if e != nil {
		return d, nil, e
	}
	if covers != nil {
		d.CoversDeliveryRevision = *covers
	}
	if json.Unmarshal(raw, &d.Manifest) != nil {
		return d, nil, ErrConnectionUnavailable
	}
	var history []RuntimeDelivery
	if json.Unmarshal(lineage, &history) != nil {
		return d, nil, ErrConnectionUnavailable
	}
	return d, history, nil
}

const runtimeDeliveryColumns = `id,desired_revision,kind,ownership_digest,covers_delivery_revision,manifest,lineage`

func createCleanup(ctx context.Context, tx pgx.Tx, c Connection, newRevision, cover int64) error {
	rows, e := tx.Query(ctx, `SELECT `+runtimeDeliveryColumns+` FROM ipsec_runtime_deliveries WHERE connection_id=$1 AND org_id=$2 AND kind='apply' ORDER BY desired_revision`, c.ID, c.OrgID)
	if e != nil {
		return createError(e)
	}
	lineage := []RuntimeDelivery{}
	for rows.Next() {
		d, _, e := scanDelivery(rows)
		if e != nil {
			rows.Close()
			return createError(e)
		}
		lineage = append(lineage, d)
	}
	e = rows.Err()
	rows.Close()
	if e != nil || len(lineage) == 0 {
		return ErrConnectionUnavailable
	}
	latest := lineage[len(lineage)-1]
	manifest, _ := runtimeHash(latest.Manifest)
	raw, digest := runtimeHash(lineage)
	_, e = tx.Exec(ctx, `INSERT INTO ipsec_runtime_deliveries(id,connection_id,org_id,node_id,site_id,desired_revision,kind,configuration_revision,ownership_digest,manifest,lineage,covers_delivery_revision) VALUES($1,$2,$3,$4,$5,$6,'cleanup',1,$7,$8,$9,$10)`, uuid.New(), c.ID, c.OrgID, c.HistoricalGatewayNodeID, c.HistoricalSiteID, newRevision, digest, manifest, raw, cover)
	if e != nil {
		return createError(e)
	}
	return nil
}

// Full immutable lineage is retained. Refuse new generations before exposing
// material if a later cleanup could exceed the bounded journal/wire envelope.
func runtimeCapacity(ctx context.Context, tx pgx.Tx, c Connection, manifest RuntimeManifest) error {
	_, digest := runtimeHash(manifest)
	candidate, _ := runtimeHash(RuntimeDelivery{ID: uuid.New(), DesiredRevision: c.DesiredRevision, Kind: "apply", OwnershipDigest: digest, Manifest: manifest})
	var count, size int
	e := tx.QueryRow(ctx, `SELECT count(*),coalesce(sum(octet_length(jsonb_build_object('delivery_id',id,'desired_revision',desired_revision,'kind',kind,'ownership_digest',ownership_digest,'manifest',manifest)::text)+2),0) FROM ipsec_runtime_deliveries WHERE connection_id=$1 AND org_id=$2 AND kind='apply'`, c.ID, c.OrgID).Scan(&count, &size)
	if e != nil {
		return createError(e)
	}
	if count >= 64 || size+len(candidate)+2 > 480*1024 {
		return ErrConnectionIneligible
	}
	return nil
}
