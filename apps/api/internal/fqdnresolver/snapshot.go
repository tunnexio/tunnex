package fqdnresolver

// This file is the narrow Lane 2 -> Lane 3 seam.  It exposes only durable,
// active selected-context generations; resolver observations, pending rows,
// withdrawn rows, and diagnostic last-good data are deliberately not compiler
// input.  The compiler owns entitlement and organization opt-in decisions.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/tunnexio/tunnex/apps/api/internal/policyspec"
)

// ActiveGeneration is an immutable, database-backed answer snapshot suitable
// for a later policy compiler adapter. Sequence is historical ordering only;
// the compiler derives its content identity from this selected-context answer
// set so a timestamp or retry cannot masquerade as a policy change.
type ActiveGeneration struct {
	ApplicationIPsecPath *policyspec.FQDNApplicationIPsecPath
	ResolverKind         string
	OrgID, ResourceID    uuid.UUID
	Hostname, Protocol   string
	PortLow, PortHigh    *int32
	Sequence             int64
	Context              Context
	// ResolverConfig is the immutable direct-endpoint revision that produced
	// this generation. Compiler consumers must reject an active row when its
	// current context no longer has this exact active revision.
	ResolverConfig ResolverConfig
	TTL            time.Duration
	ResolvedAt     time.Time
	Addresses      []netip.Addr
}

// ActiveGenerationReader is the read-only dependency Lane 3 consumes when it
// constructs a policy snapshot. Implementations must never return pending,
// retired, withdrawn, draft, or context-mismatched rows as active.
type ActiveGenerationReader interface {
	ActiveGenerations(context.Context, uuid.UUID) ([]ActiveGeneration, error)
}

// SnapshotEligibleSQL is THE definition of "this generation authorizes traffic now" (FQDN-UX-1 D7),
// as one SQL boolean over the aliases g (fqdn_resource_answer_generations) and r (fqdn_resources). It is
// exactly the predicate ActiveGenerationsWithQuery selects with (that query appends it to its WHERE), so
// the resources list can show "healthy" with the same meaning:
//   - g is active and bound to the resource's current site, resolved by its selected gateway or (D17) by a
//     failover gateway of that site (never for IPsec-resolved or application-path resources);
//   - the gateway is active, bound to that site, and not revoked;
//   - the generation's resolver configuration is still the active one (or, D25, was replaced less than 60 s
//     ago by a configuration that still serves the hostname), its profile still matches the
//     hostname by the longest suffix (or is the legacy default with no suffix match), and an IPsec
//     profile or application path is still valid;
//   - resolved_at + effective_ttl is still in the future by the DATABASE clock (a D12 grace generation
//     carries its shortened TTL, so the same test covers the grace bound).
//
// Not included, and the caller's job: the organization's opt-in (organizations.fqdn_resources_enabled) and
// the deployment licence, which the compiler checks separately; and the static-records ownership check
// ActiveGenerationsWithQuery performs in Go on each returned row. Archived resources (D3) need no clause
// here: archiving clears the resolver binding (CHECK fqdn_resources_archived_unbound), so the site match
// above already excludes them, and the predicate keeps working on schemas older than the archive column.
const SnapshotEligibleSQL = `(g.state='active'
 AND r.id=g.resource_id AND r.org_id=g.org_id
 AND r.resolver_site_id=g.resolver_site_id
 AND (g.resolver_node_id=r.resolver_node_id OR (r.application_ipsec_connection_id IS NULL AND g.resolver_kind=''))
 AND EXISTS (SELECT 1 FROM nodes n WHERE n.id=g.resolver_node_id AND n.org_id=g.org_id AND n.site_id=g.resolver_site_id AND n.status='active' AND n.revoked_at IS NULL)
 AND isfinite(g.resolved_at)
 AND g.effective_ttl BETWEEN interval '30 seconds' AND interval '1 hour'
 AND g.resolved_at <= clock_timestamp()
 AND g.resolved_at + g.effective_ttl > clock_timestamp()
 AND (r.application_ipsec_connection_id IS NULL OR fqdn_application_ipsec_path_valid(r.org_id,r.resolver_site_id,r.resolver_node_id,r.application_ipsec_connection_id,r.application_ipsec_configuration_revision))
 AND (r.application_ipsec_connection_id IS NULL OR (g.resolver_kind='static_cname' AND g.application_desired_revision=(SELECT desired_revision FROM ipsec_connections WHERE id=r.application_ipsec_connection_id AND org_id=r.org_id) AND NOT EXISTS(SELECT 1 FROM fqdn_resource_generation_answers a WHERE a.generation_id=g.id AND NOT EXISTS(SELECT 1 FROM ipsec_aws_remote_prefixes p WHERE p.connection_id=r.application_ipsec_connection_id AND p.org_id=r.org_id AND a.address <<= p.cidr))))
 AND EXISTS (
  SELECT 1
    FROM fqdn_resolver_context_configs cfg
    JOIN fqdn_resolver_context_profiles profile
      ON profile.config_id=cfg.id AND profile.org_id=cfg.org_id
     AND profile.id=COALESCE(g.resolver_profile_id,cfg.id)
   WHERE cfg.id=g.resolver_config_id AND cfg.org_id=g.org_id
     AND cfg.site_id=g.resolver_site_id AND cfg.gateway_id=g.resolver_node_id
     AND (cfg.state='active' OR (
       -- D25: a saved DNS profile retired this configuration. Its generation keeps access until the
       -- replacement generation publishes, at most 60 s after the replacement, and only while the
       -- gateway's new active configuration still has a profile whose suffix serves this hostname.
       -- Never for IPsec-resolved or application-path resources.
       cfg.state='retired' AND cfg.retired_at + interval '60 seconds' > clock_timestamp()
       AND r.application_ipsec_connection_id IS NULL AND profile.ipsec_connection_id IS NULL
       AND EXISTS (
         SELECT 1 FROM fqdn_resolver_context_configs nc
           JOIN fqdn_resolver_context_profile_suffixes ns ON ns.config_id=nc.id AND ns.org_id=nc.org_id
          WHERE nc.org_id=g.org_id AND nc.site_id=g.resolver_site_id AND nc.gateway_id=g.resolver_node_id AND nc.state='active'
            AND (lower(r.fqdn)=ns.suffix OR lower(r.fqdn) LIKE '%.'||ns.suffix)
       )
     ))
     AND (profile.ipsec_connection_id IS NULL OR fqdn_ipsec_resolver_profile_valid(profile.id,profile.org_id))
     AND (g.resolver_node_id=r.resolver_node_id OR profile.ipsec_connection_id IS NULL)
     AND (
    (profile.legacy_default AND COALESCE(g.resolver_match_suffix,'')=''
      AND NOT EXISTS (
        SELECT 1
          FROM fqdn_resolver_context_profiles candidate_profile
          JOIN fqdn_resolver_context_profile_suffixes candidate
            ON candidate.profile_id=candidate_profile.id
           AND candidate.config_id=candidate_profile.config_id
           AND candidate.org_id=candidate_profile.org_id
         WHERE candidate_profile.config_id=cfg.id
           AND candidate_profile.org_id=cfg.org_id
           AND (lower(r.fqdn)=candidate.suffix OR lower(r.fqdn) LIKE '%.'||candidate.suffix)
      )
    )
    OR (
      NOT profile.legacy_default
      AND EXISTS (
        SELECT 1
          FROM fqdn_resolver_context_profile_suffixes suffix
         WHERE suffix.profile_id=profile.id
           AND suffix.config_id=profile.config_id
           AND suffix.org_id=profile.org_id
           AND suffix.suffix=g.resolver_match_suffix
           AND (lower(r.fqdn)=suffix.suffix OR lower(r.fqdn) LIKE '%.'||suffix.suffix)
      )
      AND NOT EXISTS (
        SELECT 1
          FROM fqdn_resolver_context_profiles candidate_profile
          JOIN fqdn_resolver_context_profile_suffixes candidate
            ON candidate.profile_id=candidate_profile.id
           AND candidate.config_id=candidate_profile.config_id
           AND candidate.org_id=candidate_profile.org_id
         WHERE candidate_profile.config_id=cfg.id
           AND candidate_profile.org_id=cfg.org_id
           AND length(candidate.suffix)>length(g.resolver_match_suffix)
           AND (lower(r.fqdn)=candidate.suffix OR lower(r.fqdn) LIKE '%.'||candidate.suffix)
      )
    )
  )
 ))`

// ActiveGenerations returns the current immutable generation for each FQDN
// resource in an organization. The selected Site/Gateway pair is joined back
// to the current resource row so an old generation cannot compile after a
// resolver-context edit, even before a scheduler tick records its withdrawal.
func (s *PostgresStore) ActiveGenerations(ctx context.Context, orgID uuid.UUID) ([]ActiveGeneration, error) {
	return ActiveGenerationsWithQuery(ctx, s.pool, orgID)
}

// ActiveGenerationQuery is satisfied by the runtime's already-locked transaction.
// Pool and transaction readers deliberately share the exact selected-generation
// SQL and decoder; pending, withdrawn and superseded contexts stay excluded.
type ActiveGenerationQuery interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}

func ActiveGenerationsWithQuery(ctx context.Context, query ActiveGenerationQuery, orgID uuid.UUID) ([]ActiveGeneration, error) {
	if query == nil || orgID == uuid.Nil {
		return nil, fmt.Errorf("active FQDN generation reader unavailable")
	}
	rows, err := query.Query(ctx, `
SELECT g.org_id,g.resource_id,r.fqdn,r.protocol,r.port_low,r.port_high,
       g.generation,g.resolver_site_id,g.resolver_node_id,g.effective_ttl,g.resolved_at,
       cfg.id,cfg.version,profile.id,profile.name,profile.provider_hint,COALESCE(g.resolver_match_suffix,''),
       COALESCE(to_jsonb(profile)->'static_records','[]'::jsonb),
       (SELECT COALESCE(jsonb_agg(jsonb_build_object('id',owner.id,'zone_suffixes',
          (SELECT COALESCE(jsonb_agg(s.suffix ORDER BY s.suffix),'[]'::jsonb) FROM fqdn_resolver_context_profile_suffixes s WHERE s.profile_id=owner.id AND s.org_id=owner.org_id)) ORDER BY owner.ordinal),'[]'::jsonb)
          FROM fqdn_resolver_context_profiles owner WHERE owner.config_id=cfg.id AND owner.org_id=cfg.org_id),
       CASE WHEN profile.ipsec_connection_id IS NULL THEN NULL ELSE jsonb_build_object('connection_id',profile.ipsec_connection_id,'configuration_revision',profile.ipsec_configuration_revision,'source_address',host(profile.ipsec_source_address)) END,
       (SELECT COALESCE(jsonb_agg(jsonb_build_object('address',host(e.address),'port',e.port,'transport',e.transport) ORDER BY e.ordinal),'[]'::jsonb)
          FROM fqdn_resolver_context_profile_endpoints e
         WHERE e.profile_id=profile.id AND e.org_id=profile.org_id),
       ARRAY(SELECT host(a.address)
               FROM fqdn_resource_generation_answers a
              WHERE a.generation_id=g.id AND a.org_id=g.org_id
              ORDER BY a.address),
 CASE WHEN r.application_ipsec_connection_id IS NULL THEN NULL ELSE jsonb_build_object('connection_id',r.application_ipsec_connection_id,'configuration_revision',r.application_ipsec_configuration_revision) END,g.resolver_kind
FROM fqdn_resource_answer_generations g
JOIN fqdn_resources r
  ON r.id=g.resource_id AND r.org_id=g.org_id
 AND r.resolver_site_id=g.resolver_site_id
JOIN nodes n
  ON n.id=g.resolver_node_id AND n.org_id=g.org_id
 AND n.site_id=g.resolver_site_id AND n.status='active' AND n.revoked_at IS NULL
JOIN fqdn_resolver_context_configs cfg
 ON cfg.id=g.resolver_config_id AND cfg.org_id=g.org_id
 AND cfg.site_id=g.resolver_site_id AND cfg.gateway_id=g.resolver_node_id
 AND cfg.state IN ('active','retired') -- SnapshotEligibleSQL decides (D25)
JOIN fqdn_resolver_context_profiles profile
  ON profile.config_id=cfg.id AND profile.org_id=cfg.org_id
 AND profile.id=COALESCE(g.resolver_profile_id,cfg.id)
WHERE g.org_id=$1 AND `+SnapshotEligibleSQL+`
ORDER BY g.resource_id`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []ActiveGeneration{}
	for rows.Next() {
		var g ActiveGeneration
		var site, gateway uuid.UUID
		var config uuid.UUID
		var profile uuid.UUID
		var configVersion int64
		var profileName, profileProvider, matchedSuffix string
		var endpointJSON, pathJSON, staticJSON, ownershipJSON, applicationJSON []byte
		var raw []string
		if err := rows.Scan(&g.OrgID, &g.ResourceID, &g.Hostname, &g.Protocol, &g.PortLow, &g.PortHigh,
			&g.Sequence, &site, &gateway, &g.TTL, &g.ResolvedAt, &config, &configVersion,
			&profile, &profileName, &profileProvider, &matchedSuffix, &staticJSON, &ownershipJSON, &pathJSON, &endpointJSON, &raw, &applicationJSON, &g.ResolverKind); err != nil {
			return nil, err
		}
		if len(applicationJSON) > 0 {
			if err := json.Unmarshal(applicationJSON, &g.ApplicationIPsecPath); err != nil {
				return nil, err
			}
		}
		g.Context = Context{ResolverID: site.String(), GatewayID: gateway.String()}
		g.ResolverConfig = ResolverConfig{
			ID: config.String(), Version: configVersion, ProfileID: profile.String(),
			ProfileName: profileName, ProfileProvider: profileProvider, MatchedSuffix: matchedSuffix,
		}
		if len(pathJSON) > 0 {
			if err := json.Unmarshal(pathJSON, &g.ResolverConfig.IPsecPath); err != nil {
				return nil, err
			}
		}
		if err := json.Unmarshal(staticJSON, &g.ResolverConfig.StaticRecords); err != nil {
			return nil, fmt.Errorf("invalid static FQDN generation %s", g.ResourceID)
		}
		if len(g.ResolverConfig.StaticRecords) > 0 {
			var owners []ResolverProfile
			if err := json.Unmarshal(ownershipJSON, &owners); err != nil {
				return nil, fmt.Errorf("invalid static authority snapshot for %s", g.ResourceID)
			}
			if !staticProfileOwnsRecords(ResolverProfile{ID: g.ResolverConfig.ProfileID, StaticRecords: g.ResolverConfig.StaticRecords}, owners) {
				continue
			}
		}
		if err := json.Unmarshal(endpointJSON, &g.ResolverConfig.Endpoints); err != nil || !g.Context.valid() || !g.ResolverConfig.valid() || len(raw) == 0 || len(raw) > MaxAnswers {
			return nil, fmt.Errorf("invalid active FQDN generation %s", g.ResourceID)
		}
		g.Addresses = make([]netip.Addr, 0, len(raw))
		for _, value := range raw {
			address, err := netip.ParseAddr(value)
			if err != nil || !address.IsValid() {
				return nil, fmt.Errorf("invalid active FQDN answer for %s", g.ResourceID)
			}
			g.Addresses = append(g.Addresses, address)
		}
		out = append(out, g)
	}
	return out, rows.Err()
}
