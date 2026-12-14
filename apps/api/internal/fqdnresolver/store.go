package fqdnresolver

// The persistence port is deliberately separate from Resolver.  A resolver is
// allowed to return only DNS observations; it never gets authority to choose a
// site, gateway, or active generation.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/tunnexio/tunnex/apps/api/internal/policyspec"
)

var ErrSuperseded = errors.New("fqdn resolver work was superseded")

// Withdrawal causes written by the resources service (FQDN-UX-1 D3/D4), not by the scheduler. They are
// approved history: archive stops resolution for good; an edit withdraws and is due again at once.
const (
	WithdrawalArchived       WithdrawalCause = "archived"
	WithdrawalResourceEdited WithdrawalCause = "resource_edited"
)

var (
	// ErrGraceOver (FQDN-UX-1 D12): the bounded grace of the active generation has ended.
	ErrGraceOver = errors.New("fqdn resolver grace is over")
	// ErrNoActiveGeneration: a grace was asked for a resource with no active generation.
	ErrNoActiveGeneration = errors.New("fqdn resolver has no active generation to keep")
)

// GraceMax is the F2 bound: the last good generation never outlives a resolver failure by more than this,
// nor its own TTL expiry by more than this.
const GraceMax = 5 * time.Minute

// Work is server-derived work for one resource. Context is never accepted from
// an API client or a DNS transport: Due reads the selected (site,gateway) pair
// stored by Lane 1 and Publish/Withdraw check it again while holding the row.
type Work struct {
	ApplicationIPsecPath       *policyspec.FQDNApplicationIPsecPath
	ApplicationDesiredRevision int64
	OrgID, ResourceID          uuid.UUID
	Hostname                   string
	Context                    Context
	// ResolverConfig is the immutable endpoint snapshot selected by the server
	// for this specific refresh. It stays outside Context so existing context
	// identity comparisons remain exact and configuration changes are explicit.
	ResolverConfig     ResolverConfig
	ExpectedGeneration int64
	// AnswerPolicy (FQDN-UX-1 D1) is derived by Due from persisted state. Nil filters nothing.
	AnswerPolicy *AnswerPolicy
}

// Store is the Lane 1 storage seam consumed by the scheduler.
type Store interface {
	Due(context.Context, time.Time, int) ([]Work, error)
	Publish(context.Context, Work, Generation) error
	Withdraw(context.Context, Work, WithdrawalCause, time.Time) error
}

// AfterCommit receives durable lifecycle changes.  It is intentionally a small
// port: the scheduler must not import the policy compiler or audit implementation
// (both are owned by later lanes).  Calls happen only after the serializable
// transaction has committed; a callback failure cannot make a published answer
// appear to have been rolled back.
type AfterCommit interface {
	Published(context.Context, Work, Generation)
	Withdrawn(context.Context, Work, WithdrawalCause, time.Time)
}

// AuditHook and PolicyHook are separately owned consumers of a durable answer
// transition.  Lane 3 can implement either (or both) without this package
// importing its compiler, notifier, or audit writer.
type AuditHook interface {
	FQDNPublished(context.Context, Work, Generation)
	FQDNWithdrawn(context.Context, Work, WithdrawalCause, time.Time)
}
type PolicyHook interface {
	InvalidateFQDN(context.Context, Work)
}

// Hooks adapts optional audit and policy/push consumers to AfterCommit.
type Hooks struct {
	Audit  AuditHook
	Policy PolicyHook
}

func (h Hooks) Published(ctx context.Context, w Work, g Generation) {
	if h.Audit != nil {
		h.Audit.FQDNPublished(ctx, w, g)
	}
	if h.Policy != nil {
		h.Policy.InvalidateFQDN(ctx, w)
	}
}

// GraceStarted (FQDN-UX-1 D12) audits the kept answers and re-pushes policy: a gateway at policy v17 gets
// the shortened expiry of the grace generation (D2).
func (h Hooks) GraceStarted(ctx context.Context, w Work, failedAt, until time.Time) {
	if a, ok := h.Audit.(interface {
		FQDNGraceStarted(context.Context, Work, time.Time, time.Time)
	}); ok && h.Audit != nil {
		a.FQDNGraceStarted(ctx, w, failedAt, until)
	}
	if h.Policy != nil {
		h.Policy.InvalidateFQDN(ctx, w)
	}
}

func (h Hooks) Withdrawn(ctx context.Context, w Work, c WithdrawalCause, at time.Time) {
	if h.Audit != nil {
		h.Audit.FQDNWithdrawn(ctx, w, c, at)
	}
	if h.Policy != nil {
		h.Policy.InvalidateFQDN(ctx, w)
	}
}

type PostgresStore struct {
	pool       *pgxpool.Pool
	retryAfter time.Duration
	after      AfterCommit
}

func NewPostgresStore(pool *pgxpool.Pool) *PostgresStore {
	return &PostgresStore{pool: pool, retryAfter: MinTTL}
}

// WithAfterCommit attaches audit/policy-invalidation delivery without coupling
// this lifecycle package to its eventual consumer implementation.
func (s *PostgresStore) WithAfterCommit(after AfterCommit) *PostgresStore {
	s.after = after
	return s
}

// NextRefreshAt reads only deadlines for server-selected resources. Database
// time supplies the deadline of new work; refresh/retry times stay unchanged.
// A past deadline is bounded by the scheduler's wake floor, never a forced refresh.
func (s *PostgresStore) NextRefreshAt(ctx context.Context) (time.Time, error) {
	var at *time.Time
	err := s.pool.QueryRow(ctx, `SELECT min(deadline) FROM (
 SELECT CASE
  WHEN g.state='active' AND g.last_good_at < g.resolved_at THEN g.resolved_at + g.effective_ttl
  WHEN g.state='active' THEN g.activated_at + g.effective_ttl * 0.8
  WHEN g.state='withdrawn' AND g.failure_code='resource_edited' THEN g.ended_at
  WHEN g.state='withdrawn' AND `+withdrawnUnderStaleConfigSQL+` THEN clock_timestamp()
  WHEN g.state='withdrawn' THEN g.ended_at + $1::interval
  WHEN g.id IS NULL THEN clock_timestamp()
 END AS deadline
 FROM fqdn_resources r
 JOIN organizations o ON o.id=r.org_id AND o.deleted_at IS NULL AND o.fqdn_resources_enabled
 LEFT JOIN LATERAL (
  SELECT id,org_id,state,activated_at,effective_ttl,ended_at,failure_code,last_good_at,resolved_at,resolver_config_id,resolver_node_id FROM fqdn_resource_answer_generations
  WHERE org_id=r.org_id AND resource_id=r.id ORDER BY generation DESC LIMIT 1
 ) g ON true
 WHERE r.resolver_site_id IS NOT NULL AND r.resolver_node_id IS NOT NULL
 ) deadlines`, s.retryAfter.String()).Scan(&at)
	if err != nil || at == nil {
		return time.Time{}, err
	}
	return *at, nil
}

// Due returns only resources with a server-selected active Site/Gateway pair.
// A missing pair is a draft, not an invitation to use a public resolver.
func (s *PostgresStore) Due(ctx context.Context, now time.Time, limit int) ([]Work, error) {
	return s.due(ctx, now, limit, 0)
}

// DueForRefresh admits an early refresh from the existing generation cutoff.
// Actual now still governs withdrawals/retries; lookahead is not a future clock.
func (s *PostgresStore) DueForRefresh(ctx context.Context, now time.Time, limit int, headroom time.Duration) ([]Work, error) {
	if headroom < 0 || headroom > MaxTTL {
		return nil, fmt.Errorf("invalid refresh headroom")
	}
	return s.due(ctx, now, limit, headroom)
}

func (s *PostgresStore) due(ctx context.Context, now time.Time, limit int, headroom time.Duration) ([]Work, error) {
	if limit <= 0 {
		return nil, nil
	}
	rows, err := s.pool.Query(ctx, `
SELECT r.org_id,r.id,r.fqdn,r.resolver_site_id,r.resolver_node_id,
       COALESCE((SELECT max(g.generation) FROM fqdn_resource_answer_generations g WHERE g.org_id=r.org_id AND g.resource_id=r.id),0),
       cfg.id,cfg.version,cfg.profiles,cfg.legacy_endpoints,
 CASE WHEN r.application_ipsec_connection_id IS NULL THEN NULL ELSE jsonb_build_object('connection_id',r.application_ipsec_connection_id,'configuration_revision',r.application_ipsec_configuration_revision) END,COALESCE((SELECT desired_revision FROM ipsec_connections WHERE id=r.application_ipsec_connection_id AND org_id=r.org_id),0),
 `+resolverGatewayLiveSQL("r.resolver_node_id")+`
FROM fqdn_resources r
JOIN organizations o ON o.id=r.org_id AND o.deleted_at IS NULL AND o.fqdn_resources_enabled
LEFT JOIN LATERAL (
  SELECT c.id,c.version,
`+configProfilesJSONSQL+` AS profiles,
         COALESCE((SELECT jsonb_agg(jsonb_build_object('address',host(e.address),'port',e.port,'transport',e.transport) ORDER BY e.ordinal) FROM fqdn_resolver_context_endpoints e WHERE e.config_id=c.id AND e.org_id=c.org_id),'[]'::jsonb) AS legacy_endpoints
  FROM fqdn_resolver_context_configs c
  WHERE c.org_id=r.org_id AND c.site_id=r.resolver_site_id AND c.gateway_id=r.resolver_node_id AND c.state='active'
) cfg ON true
WHERE r.resolver_site_id IS NOT NULL AND r.resolver_node_id IS NOT NULL
  AND (
    NOT EXISTS (SELECT 1 FROM fqdn_resource_answer_generations g WHERE g.org_id=r.org_id AND g.resource_id=r.id)
    OR EXISTS (
      SELECT 1 FROM fqdn_resource_answer_generations g
      WHERE g.org_id=r.org_id AND g.resource_id=r.id AND g.state='active'
        AND (
          -- An ordinary generation refreshes at 80 % of its TTL (or within the scheduling headroom).
          ((g.last_good_at IS NULL OR g.last_good_at >= g.resolved_at)
            AND (g.activated_at + (g.effective_ttl * 0.8) <= $1
                 OR g.resolved_at + g.effective_ttl <= $1 + $4::interval))
          -- A D12 grace generation is due at its end only: no repeated queries to a failing gateway.
          OR (g.last_good_at < g.resolved_at AND g.resolved_at + g.effective_ttl <= $1)
        )
    )
    OR (
      EXISTS (
        SELECT 1 FROM fqdn_resource_answer_generations g
        WHERE g.org_id=r.org_id AND g.resource_id=r.id AND g.state='active'
      )
      AND NOT EXISTS (
      -- A configuration replacement/removal immediately makes the old
      -- generation ineligible. Queue a fail-closed refresh/withdrawal rather
      -- than leaving it active until its TTL timer happens to fire.
      SELECT 1
      FROM fqdn_resource_answer_generations g
      JOIN fqdn_resolver_context_configs c
        ON c.id=g.resolver_config_id AND c.org_id=g.org_id AND c.state='active'
      WHERE g.org_id=r.org_id AND g.resource_id=r.id AND g.state='active'
        AND c.site_id=r.resolver_site_id AND c.gateway_id=g.resolver_node_id
        -- D17: a failover generation stays current while the selected gateway is down, and is
        -- replaced at once when the selected gateway is live again.
        AND (g.resolver_node_id=r.resolver_node_id OR NOT `+resolverGatewayLiveSQL("r.resolver_node_id")+`)
      )
    )
    OR EXISTS (
      SELECT 1 FROM fqdn_resource_answer_generations g
      WHERE g.org_id=r.org_id AND g.resource_id=r.id AND g.state='withdrawn'
        AND (g.failure_code='resource_edited' OR g.ended_at + $2::interval <= $1 OR `+withdrawnUnderStaleConfigSQL+`)
        AND g.generation=(SELECT max(x.generation) FROM fqdn_resource_answer_generations x WHERE x.org_id=r.org_id AND x.resource_id=r.id)
    )
  )
ORDER BY COALESCE(
 (SELECT min(g.resolved_at + g.effective_ttl) FROM fqdn_resource_answer_generations g WHERE g.org_id=r.org_id AND g.resource_id=r.id AND g.state='active'),
 (SELECT max(g.ended_at) + $2::interval FROM fqdn_resource_answer_generations g WHERE g.org_id=r.org_id AND g.resource_id=r.id AND g.state='withdrawn'),
 '-infinity'::timestamptz), r.updated_at,r.id
LIMIT $3`, now, s.retryAfter.String(), limit, headroom.String())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Work
	needFailover := map[int]bool{}
	for rows.Next() {
		var w Work
		var site, gateway uuid.UUID
		var configID *uuid.UUID
		var configVersion *int64
		var profilesJSON, legacyEndpointsJSON, applicationJSON []byte
		var selectedLive bool
		if err := rows.Scan(&w.OrgID, &w.ResourceID, &w.Hostname, &site, &gateway, &w.ExpectedGeneration, &configID, &configVersion, &profilesJSON, &legacyEndpointsJSON, &applicationJSON, &w.ApplicationDesiredRevision, &selectedLive); err != nil {
			return nil, err
		}
		if !selectedLive {
			needFailover[len(out)] = true
		}
		if len(applicationJSON) > 0 {
			if err := json.Unmarshal(applicationJSON, &w.ApplicationIPsecPath); err != nil {
				return nil, err
			}
		}
		w.Context = Context{ResolverID: site.String(), GatewayID: gateway.String()}
		if configID != nil && configVersion != nil {
			w.ResolverConfig.ID = configID.String()
			w.ResolverConfig.Version = *configVersion
			var profiles []ResolverProfile
			if err := json.Unmarshal(profilesJSON, &profiles); err != nil {
				w.ResolverConfig = ResolverConfig{}
				out = append(out, w)
				continue
			}
			if len(profiles) == 0 {
				var legacy []ResolverEndpoint
				if err := json.Unmarshal(legacyEndpointsJSON, &legacy); err == nil && len(legacy) > 0 {
					profiles = []ResolverProfile{{ID: configID.String(), Name: "Legacy resolver", Provider: "on_premises", Endpoints: legacy, LegacyDefault: true}}
				}
			}
			profile, suffix, selectErr := selectResolverProfile(w.Hostname, profiles)
			if selectErr == nil {
				w.ResolverConfig.ProfileID = profile.ID
				w.ResolverConfig.ProfileName = profile.Name
				w.ResolverConfig.ProfileProvider = profile.Provider
				w.ResolverConfig.MatchedSuffix = suffix
				w.ResolverConfig.Endpoints = append([]ResolverEndpoint(nil), profile.Endpoints...)
				w.ResolverConfig.IPsecPath = profile.IPsecPath
				w.ResolverConfig.StaticRecords = append([]StaticRecord(nil), profile.StaticRecords...)
				if w.ApplicationIPsecPath != nil {
					w.ResolverConfig.ResolverKind = "static_cname"
				}
				if len(profile.StaticRecords) > 0 && !staticProfileOwnsRecords(profile, profiles) {
					selectErr = ErrUnboundContext
				}
			}
			if selectErr != nil || !w.ResolverConfig.valid() {
				// A malformed persisted config is not a reason to consult another
				// resolver. Leave the snapshot unusable so the scheduler withdraws.
				// Preserve static identity (with no usable config or endpoints) so
				// even an entirely shadowed profile cannot dispatch a gateway RPC.
				w.ResolverConfig = ResolverConfig{StaticRecords: w.ResolverConfig.StaticRecords}
			}
		}
		out = append(out, w)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	for i := range out {
		if needFailover[i] {
			if err := s.failover(ctx, &out[i]); err != nil {
				return nil, err
			}
		}
		policy, err := AnswerPolicyForResource(ctx, s.pool, out[i].OrgID, out[i].ResourceID)
		if err != nil {
			return nil, err
		}
		out[i].AnswerPolicy = policy
	}
	return out, nil
}

// AnswerPolicyForResource is THE FQDN-UX-1 D1 answer filter of one resource, built from persisted state
// only. Due attaches it to every Work, and the resources list can call it inside its own transaction or
// snapshot (q may be a pool or a pgx.Tx), so both use one definition.
//
//   - Refused: Tunnex's own ranges (organization pool, IPv6 pool, K8s VIP ranges, IPsec tunnel inside ranges).
//   - Approved (F4): the application path uses its connection's remote prefixes; otherwise the selected
//     site's APPROVED subnets, plus the remote prefixes of the connection of the resolver profile that
//     the hostname selects (IPsec-resolved resources).
//
// A resource that is unbound (draft or archived) gets an empty Approved set, so nothing may open.
func AnswerPolicyForResource(ctx context.Context, q ActiveGenerationQuery, orgID, resourceID uuid.UUID) (*AnswerPolicy, error) {
	rows, err := q.Query(ctx, `
SELECT r.fqdn,r.application_ipsec_connection_id,
 ARRAY(SELECT ss.cidr::text FROM site_subnets ss WHERE ss.site_id=r.resolver_site_id AND ss.status='approved' ORDER BY ss.cidr),
 COALESCE((SELECT jsonb_object_agg(x.connection_id::text,x.cidrs) FROM (SELECT rp.connection_id,jsonb_agg(rp.cidr::text ORDER BY rp.cidr) AS cidrs FROM ipsec_aws_remote_prefixes rp WHERE rp.org_id=r.org_id GROUP BY rp.connection_id) x),'{}'::jsonb),
 ARRAY(SELECT o.pool_cidr WHERE COALESCE(o.pool_cidr,'')<>''
       UNION ALL SELECT v6.pool_cidr FROM org_ipv6_pools v6 WHERE v6.org_id=r.org_id
       UNION ALL SELECT k.vip_range::text FROM k8s_clusters k WHERE k.org_id=r.org_id
       UNION ALL SELECT tc.inside_cidr::text FROM ipsec_aws_tunnel_configs tc WHERE tc.org_id=r.org_id AND tc.inside_cidr IS NOT NULL),
 COALESCE((SELECT `+configProfilesJSONSQL+` FROM fqdn_resolver_context_configs c WHERE c.org_id=r.org_id AND c.site_id=r.resolver_site_id AND c.gateway_id=r.resolver_node_id AND c.state='active'),'[]'::jsonb)
FROM fqdn_resources r JOIN organizations o ON o.id=r.org_id
WHERE r.id=$2 AND r.org_id=$1`, orgID, resourceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return nil, err
		}
		return &AnswerPolicy{}, nil
	}
	var hostname string
	var application *uuid.UUID
	var siteApproved, tunnex []string
	var remoteJSON, profilesJSON []byte
	if err := rows.Scan(&hostname, &application, &siteApproved, &remoteJSON, &tunnex, &profilesJSON); err != nil {
		return nil, err
	}
	rows.Close()
	var remote map[string][]string
	if err := json.Unmarshal(remoteJSON, &remote); err != nil {
		return nil, err
	}
	parse := func(raw []string) []netip.Prefix {
		out := make([]netip.Prefix, 0, len(raw))
		for _, r := range raw {
			if p, err := netip.ParsePrefix(r); err == nil {
				out = append(out, p.Masked())
			}
		}
		return out
	}
	p := &AnswerPolicy{Refused: parse(tunnex)}
	if application != nil {
		p.Approved = parse(remote[application.String()])
		return p, nil
	}
	p.Approved = parse(siteApproved)
	var profiles []ResolverProfile
	if json.Unmarshal(profilesJSON, &profiles) == nil {
		if profile, _, err := selectResolverProfile(hostname, profiles); err == nil && profile.IPsecPath != nil {
			p.Approved = append(p.Approved, parse(remote[profile.IPsecPath.ConnectionID])...)
		}
	}
	return p, nil
}

// configProfilesJSONSQL renders every profile of the config aliased c as the JSON Due and the failover
// search decode into []ResolverProfile.
const configProfilesJSONSQL = `COALESCE((
           SELECT jsonb_agg(jsonb_build_object(
             'id',p.id,'name',p.name,'provider',p.provider_hint,'legacy_default',p.legacy_default,
             'static_records',COALESCE(to_jsonb(p)->'static_records','[]'::jsonb),
             'ipsec_path',CASE WHEN p.ipsec_connection_id IS NULL THEN NULL ELSE jsonb_build_object('connection_id',p.ipsec_connection_id,'configuration_revision',p.ipsec_configuration_revision,'source_address',host(p.ipsec_source_address)) END,
             'zone_suffixes',COALESCE((SELECT jsonb_agg(s.suffix ORDER BY length(s.suffix) DESC,s.suffix) FROM fqdn_resolver_context_profile_suffixes s WHERE s.profile_id=p.id AND s.org_id=p.org_id),'[]'::jsonb),
             'endpoints',COALESCE((SELECT jsonb_agg(jsonb_build_object('address',host(pe.address),'port',pe.port,'transport',pe.transport) ORDER BY pe.ordinal) FROM fqdn_resolver_context_profile_endpoints pe WHERE pe.profile_id=p.id AND pe.org_id=p.org_id),'[]'::jsonb)
           ) ORDER BY p.ordinal)
           FROM fqdn_resolver_context_profiles p WHERE p.config_id=c.id AND p.org_id=c.org_id
         ),'[]'::jsonb)`

// withdrawnUnderStaleConfigSQL (FQDN-UX-1 D23) is true for a withdrawn generation g of resource r when the
// selected gateway now has an active resolver configuration other than the one g was withdrawn under: a
// DNS profile was saved, so the resource is due at once instead of after the retry. With no active
// configuration it is false, so a resource with nothing to resolve with never spins; a D17 failover
// withdrawal (made under the standby's configuration) keeps the normal retry.
const withdrawnUnderStaleConfigSQL = `(EXISTS (SELECT 1 FROM fqdn_resolver_context_configs sc WHERE sc.org_id=r.org_id AND sc.site_id=r.resolver_site_id AND sc.gateway_id=r.resolver_node_id AND sc.state='active' AND sc.id IS DISTINCT FROM g.resolver_config_id) AND g.resolver_node_id=r.resolver_node_id)`

// resolverGatewayLiveSQL is the D17 liveness test of a gateway: enrolled, not revoked, and reported within
// the 90-second window the FQDN DNS capability checks already use.
func resolverGatewayLiveSQL(gateway string) string {
	return `EXISTS(SELECT 1 FROM nodes ln WHERE ln.id=` + gateway + ` AND ln.status='active' AND ln.revoked_at IS NULL AND ln.policy_reported_at BETWEEN clock_timestamp()-interval '90 seconds' AND clock_timestamp())`
}

// resolverGatewayAuthorizedSQL (D17) says whether gateway may resolve for the resource aliased r: it is
// the selected gateway, or the selected one is not live and gateway is a live gateway of the same site
// and the resource is not on the AWS IPsec application path. Profile compatibility is decided by Due;
// the mailbox and publication re-check this predicate inside their transactions.
func resolverGatewayAuthorizedSQL(r, gateway string) string {
	return `(` + gateway + `=` + r + `.resolver_node_id OR (` + r + `.application_ipsec_connection_id IS NULL AND NOT ` + resolverGatewayLiveSQL(r+".resolver_node_id") + ` AND ` + resolverGatewayLiveSQL(gateway) + ` AND EXISTS(SELECT 1 FROM nodes sn WHERE sn.id=` + gateway + ` AND sn.org_id=` + r + `.org_id AND sn.site_id=` + r + `.resolver_site_id)))`
}

// failover (D17) moves Work whose selected gateway is offline or revoked to the first live gateway of the
// same site whose active configuration selects a COMPATIBLE profile for the hostname: same matched suffix,
// no IPsec path, and the same forwarding endpoints or the same fixed records. The resource and its rules
// do not change; Work keeps its expected generation. Without such a gateway the Work stays on the selected
// one (its lookup then fails into grace and withdrawal, as before).
func (s *PostgresStore) failover(ctx context.Context, w *Work) error {
	selected := w.ResolverConfig
	if w.ApplicationIPsecPath != nil || selected.IPsecPath != nil || selected.ResolverKind != "" || !selected.valid() {
		return nil
	}
	rows, err := s.pool.Query(ctx, `SELECT n.id,c.id,c.version,`+configProfilesJSONSQL+`
FROM nodes n JOIN fqdn_resolver_context_configs c ON c.org_id=n.org_id AND c.site_id=n.site_id AND c.gateway_id=n.id AND c.state='active'
WHERE n.org_id=$1 AND n.site_id=$2 AND n.id<>$3 AND `+resolverGatewayLiveSQL("n.id")+`
ORDER BY n.id`, w.OrgID, w.Context.ResolverID, w.Context.GatewayID)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var gateway, config uuid.UUID
		var version int64
		var profilesJSON []byte
		if err := rows.Scan(&gateway, &config, &version, &profilesJSON); err != nil {
			return err
		}
		var profiles []ResolverProfile
		if json.Unmarshal(profilesJSON, &profiles) != nil {
			continue
		}
		profile, suffix, err := selectResolverProfile(w.Hostname, profiles)
		if err != nil || suffix != selected.MatchedSuffix || !compatibleFailoverProfile(selected, profile) {
			continue
		}
		if len(profile.StaticRecords) > 0 && !staticProfileOwnsRecords(profile, profiles) {
			continue
		}
		candidate := ResolverConfig{ID: config.String(), Version: version, ProfileID: profile.ID, ProfileName: profile.Name, ProfileProvider: profile.Provider, MatchedSuffix: suffix,
			Endpoints: append([]ResolverEndpoint(nil), profile.Endpoints...), StaticRecords: append([]StaticRecord(nil), profile.StaticRecords...)}
		if !candidate.valid() {
			continue
		}
		w.Context.GatewayID = gateway.String()
		w.ResolverConfig = candidate
		return nil
	}
	return rows.Err()
}

func compatibleFailoverProfile(selected ResolverConfig, candidate ResolverProfile) bool {
	if candidate.IPsecPath != nil || candidate.LegacyDefault {
		return false
	}
	if len(selected.StaticRecords) != len(candidate.StaticRecords) || !sameResolverEndpointSet(selected.Endpoints, candidate.Endpoints) {
		return false
	}
	have := map[StaticRecord]int{}
	for _, r := range selected.StaticRecords {
		have[r]++
	}
	for _, r := range candidate.StaticRecords {
		if have[r] == 0 {
			return false
		}
		have[r]--
	}
	return true
}

func sameResolverEndpointSet(a, b []ResolverEndpoint) bool {
	if len(a) != len(b) {
		return false
	}
	have := map[ResolverEndpoint]int{}
	for _, e := range a {
		have[e]++
	}
	for _, e := range b {
		if have[e] == 0 {
			return false
		}
		have[e]--
	}
	return true
}

func (s *PostgresStore) Publish(ctx context.Context, w Work, g Generation) error {
	if !w.Context.valid() || !w.ResolverConfig.valid() || len(g.Addresses) == 0 || len(g.Addresses) > MaxAnswers {
		return ErrUnboundContext
	}
	err := s.inTx(ctx, w, func(tx pgx.Tx, next int64, site, gateway, config uuid.UUID) error {
		if w.ApplicationIPsecPath != nil {
			var ready bool
			if e := tx.QueryRow(ctx, `SELECT fqdn_application_ipsec_path_valid($1,$2,$3,$4,$5)`, w.OrgID, site, gateway, w.ApplicationIPsecPath.ConnectionID, w.ApplicationIPsecPath.ConfigurationRevision).Scan(&ready); e != nil || !ready {
				return ErrSuperseded
			}
		}
		var id uuid.UUID
		profile, parseErr := uuid.Parse(w.ResolverConfig.ProfileID)
		if parseErr != nil {
			return ErrUnboundContext
		}
		err := tx.QueryRow(ctx, `INSERT INTO fqdn_resource_answer_generations (org_id,resource_id,generation,resolver_node_id,resolver_site_id,resolver_config_id,resolver_profile_id,resolver_match_suffix,state,effective_ttl,resolved_at,resolver_kind,application_desired_revision) VALUES ($1,$2,$3,$4,$5,$6,$7,NULLIF($8,''),'pending',$9,$10,$11,NULLIF($12,0)) RETURNING id`, w.OrgID, w.ResourceID, next, gateway, site, config, profile, w.ResolverConfig.MatchedSuffix, g.TTL, g.ResolvedAt, w.ResolverConfig.ResolverKind, w.ApplicationDesiredRevision).Scan(&id)
		if err != nil {
			return err
		}
		if len(g.Dropped) > 0 {
			// D1 partial drop: the generation publishes the accepted answers and records the refused ones.
			addresses, err := droppedAddressText(g.Dropped)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `UPDATE fqdn_resource_answer_generations SET dropped_addresses=$3::inet[] WHERE id=$1 AND org_id=$2 AND state='pending'`, id, w.OrgID, addresses); err != nil {
				return err
			}
		}
		for _, address := range g.Addresses {
			if !address.IsValid() {
				return fmt.Errorf("invalid persisted address")
			}
			if _, err := tx.Exec(ctx, `INSERT INTO fqdn_resource_generation_answers(generation_id,org_id,address) VALUES($1,$2,$3::inet)`, id, w.OrgID, hostAddress(address)); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `UPDATE fqdn_resource_answer_generations SET state='retired',ended_at=$3 WHERE org_id=$1 AND resource_id=$2 AND state='active'`, w.OrgID, w.ResourceID, g.ResolvedAt); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE fqdn_resource_answer_generations SET state='active',activated_at=$3,last_good_at=$3 WHERE id=$1 AND org_id=$2`, id, w.OrgID, g.ResolvedAt)
		return err
	})
	if err == nil && s.after != nil {
		s.after.Published(ctx, w, g)
	}
	return err
}

func (s *PostgresStore) Withdraw(ctx context.Context, w Work, cause WithdrawalCause, at time.Time) error {
	return s.withdraw(ctx, w, cause, at, nil)
}

// WithdrawOutsideApprovedRanges (FQDN-UX-1 D1) withdraws like Withdraw with failure_code
// outside_approved_ranges, and stores the dropped addresses in the withdrawn row's dropped_addresses.
func (s *PostgresStore) WithdrawOutsideApprovedRanges(ctx context.Context, w Work, dropped []netip.Addr, at time.Time) error {
	if len(dropped) > MaxAnswers {
		dropped = dropped[:MaxAnswers]
	}
	return s.withdraw(ctx, w, WithdrawalOutsideApprovedRanges, at, dropped)
}

func (s *PostgresStore) withdraw(ctx context.Context, w Work, cause WithdrawalCause, at time.Time, dropped []netip.Addr) error {
	if !w.Context.valid() {
		return ErrUnboundContext
	}
	if !approvedWithdrawalCause(cause) {
		return fmt.Errorf("invalid D4 withdrawal cause %q", cause)
	}
	err := s.inTx(ctx, w, func(tx pgx.Tx, next int64, site, gateway, config uuid.UUID) error {
		// Record every D4 outcome, including a first failed attempt. This gives
		// operators typed history but no empty active generation to compile.
		var lastGood *time.Time
		if err := tx.QueryRow(ctx, `SELECT last_good_at FROM fqdn_resource_answer_generations WHERE org_id=$1 AND resource_id=$2 ORDER BY generation DESC LIMIT 1`, w.OrgID, w.ResourceID).Scan(&lastGood); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE fqdn_resource_answer_generations SET state='withdrawn',ended_at=$3,failure_code=$4 WHERE org_id=$1 AND resource_id=$2 AND state='active'`, w.OrgID, w.ResourceID, at, string(cause)); err != nil {
			return err
		}
		var resolverConfig any
		if config != uuid.Nil {
			resolverConfig = config
		}
		var resolverProfile any
		if profile, parseErr := uuid.Parse(w.ResolverConfig.ProfileID); parseErr == nil {
			resolverProfile = profile
		}
		if len(dropped) == 0 {
			_, err := tx.Exec(ctx, `INSERT INTO fqdn_resource_answer_generations (org_id,resource_id,generation,resolver_node_id,resolver_site_id,resolver_config_id,resolver_profile_id,resolver_match_suffix,state,effective_ttl,resolved_at,last_good_at,ended_at,failure_code) VALUES ($1,$2,$3,$4,$5,$6,$7,NULLIF($8,''),'withdrawn',$9,$10,$11,$10,$12)`, w.OrgID, w.ResourceID, next, gateway, site, resolverConfig, resolverProfile, w.ResolverConfig.MatchedSuffix, MinTTL, at, lastGood, string(cause))
			return err
		}
		// D1: the refused addresses go in dropped_addresses of the withdrawn row (never in its answers, which
		// would read as resolved addresses). Written only when there are some, so older schemas never see it.
		addresses, err := droppedAddressText(dropped)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO fqdn_resource_answer_generations (org_id,resource_id,generation,resolver_node_id,resolver_site_id,resolver_config_id,resolver_profile_id,resolver_match_suffix,state,effective_ttl,resolved_at,last_good_at,ended_at,failure_code,dropped_addresses) VALUES ($1,$2,$3,$4,$5,$6,$7,NULLIF($8,''),'withdrawn',$9,$10,$11,$10,$12,$13::inet[])`, w.OrgID, w.ResourceID, next, gateway, site, resolverConfig, resolverProfile, w.ResolverConfig.MatchedSuffix, MinTTL, at, lastGood, string(cause), addresses)
		return err
	})
	if err == nil && s.after != nil {
		s.after.Withdrawn(ctx, w, cause, at)
	}
	return err
}

// Grace is the FQDN-UX-1 D12 (F2) bounded grace after a resolver timeout or SERVFAIL at `at`. The first
// failure publishes a successor generation with the SAME answers (so the policy identity, the allow tuples
// and every live session are unchanged; nothing is flushed) whose resolved_at is the failure time and
// whose effective TTL runs to the EARLIER of (the old TTL expiry + 5 min) and (the failure + 5 min). Its
// last_good_at keeps the last successful resolve, which marks the row as a grace row: a later failure
// keeps it unchanged and never extends it. Past the bound it returns ErrGraceOver; with nothing active,
// ErrNoActiveGeneration. Either way the scheduler then withdraws with the real cause.
func (s *PostgresStore) Grace(ctx context.Context, w Work, at time.Time) (bool, error) {
	if !w.Context.valid() {
		return false, ErrUnboundContext
	}
	if w.ApplicationIPsecPath != nil {
		return false, ErrGraceOver // the AWS IPsec application path keeps main's immediate withdrawal
	}
	started := false
	var until time.Time
	err := s.inTx(ctx, w, func(tx pgx.Tx, next int64, _, _, _ uuid.UUID) error {
		var old uuid.UUID
		var resolved time.Time
		var ttl time.Duration
		var lastGood *time.Time
		err := tx.QueryRow(ctx, `SELECT id,resolved_at,effective_ttl,last_good_at FROM fqdn_resource_answer_generations WHERE org_id=$1 AND resource_id=$2 AND state='active'`, w.OrgID, w.ResourceID).Scan(&old, &resolved, &ttl, &lastGood)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNoActiveGeneration
		}
		if err != nil {
			return err
		}
		expiry := resolved.Add(ttl)
		if lastGood != nil && lastGood.Before(resolved) {
			if !at.Before(expiry) {
				return ErrGraceOver
			}
			return nil // already in grace: keep it exactly as it is
		}
		bound := expiry
		if at.Before(bound) {
			bound = at
		}
		remaining := bound.Add(GraceMax).Sub(at)
		if remaining < MinTTL {
			return ErrGraceOver
		}
		var successor uuid.UUID
		if err := tx.QueryRow(ctx, `INSERT INTO fqdn_resource_answer_generations (org_id,resource_id,generation,resolver_node_id,resolver_site_id,resolver_config_id,resolver_profile_id,resolver_match_suffix,state,effective_ttl,resolved_at,resolver_kind,application_desired_revision)
SELECT org_id,resource_id,$3,resolver_node_id,resolver_site_id,resolver_config_id,resolver_profile_id,resolver_match_suffix,'pending',$4,$5,resolver_kind,application_desired_revision
FROM fqdn_resource_answer_generations WHERE id=$1 AND org_id=$2 RETURNING id`, old, w.OrgID, next, remaining, at).Scan(&successor); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO fqdn_resource_generation_answers(generation_id,org_id,address) SELECT $1,org_id,address FROM fqdn_resource_generation_answers WHERE generation_id=$2 AND org_id=$3 ORDER BY address`, successor, old, w.OrgID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE fqdn_resource_answer_generations SET state='retired',ended_at=$3 WHERE id=$1 AND org_id=$2`, old, w.OrgID, at); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE fqdn_resource_answer_generations SET state='active',activated_at=$3,last_good_at=$4 WHERE id=$1 AND org_id=$2`, successor, w.OrgID, at, lastGoodOr(lastGood, resolved)); err != nil {
			return err
		}
		started, until = true, at.Add(remaining)
		return nil
	})
	if err != nil {
		return false, err
	}
	if started {
		if g, ok := s.after.(interface {
			GraceStarted(context.Context, Work, time.Time, time.Time)
		}); ok && s.after != nil {
			g.GraceStarted(ctx, w, at, until)
		}
	}
	return true, nil
}

func lastGoodOr(lastGood *time.Time, resolved time.Time) time.Time {
	if lastGood != nil && lastGood.Before(resolved) {
		return *lastGood
	}
	return resolved
}

// droppedAddressText renders D1 refused addresses as canonical host addresses for an inet[] column.
func droppedAddressText(dropped []netip.Addr) ([]string, error) {
	if len(dropped) > MaxAnswers {
		dropped = dropped[:MaxAnswers]
	}
	out := make([]string, 0, len(dropped))
	for _, a := range dropped {
		if !a.IsValid() {
			return nil, fmt.Errorf("invalid dropped address")
		}
		out = append(out, a.Unmap().String())
	}
	return out, nil
}

func approvedWithdrawalCause(c WithdrawalCause) bool {
	switch c {
	case WithdrawalNXDOMAIN, WithdrawalSERVFAIL, WithdrawalTimeout, WithdrawalDisagreement, WithdrawalOverflow, WithdrawalLastGoodExpiry, WithdrawalOutsideApprovedRanges, WithdrawalArchived, WithdrawalResourceEdited:
		return true
	default:
		return false
	}
}

func (s *PostgresStore) inTx(ctx context.Context, w Work, fn func(pgx.Tx, int64, uuid.UUID, uuid.UUID, uuid.UUID) error) error {
	return retryFQDNSerialization(ctx, nil, func() error { return s.inTxOnce(ctx, w, fn) })
}

func (s *PostgresStore) inTxOnce(ctx context.Context, w Work, fn func(pgx.Tx, int64, uuid.UUID, uuid.UUID, uuid.UUID) error) (err error) {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback(ctx)
		}
	}()
	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1::text, 0))`, w.OrgID); err != nil {
		return err
	}
	var site, gateway uuid.UUID
	var hostname string
	var appID *uuid.UUID
	var appRevision *int64
	var currentDesired int64
	err = tx.QueryRow(ctx, `SELECT resolver_site_id,resolver_node_id,fqdn,application_ipsec_connection_id,application_ipsec_configuration_revision,COALESCE((SELECT desired_revision FROM ipsec_connections WHERE id=application_ipsec_connection_id),0) FROM fqdn_resources WHERE id=$1 AND org_id=$2 FOR UPDATE`, w.ResourceID, w.OrgID).Scan(&site, &gateway, &hostname, &appID, &appRevision, &currentDesired)
	if err != nil {
		return err
	}
	if currentDesired != w.ApplicationDesiredRevision || hostname != w.Hostname || (appID == nil) != (w.ApplicationIPsecPath == nil) || (appID != nil && (appRevision == nil || appID.String() != w.ApplicationIPsecPath.ConnectionID || *appRevision != w.ApplicationIPsecPath.ConfigurationRevision)) {
		return ErrSuperseded
	}
	if site.String() != w.Context.ResolverID {
		return ErrSuperseded
	}
	if gateway.String() != w.Context.GatewayID {
		// D17: a failover gateway may publish only while the predicate still holds in this transaction.
		failover, parseErr := uuid.Parse(w.Context.GatewayID)
		if parseErr != nil || w.ApplicationIPsecPath != nil || w.ResolverConfig.IPsecPath != nil || w.ResolverConfig.ResolverKind != "" {
			return ErrSuperseded
		}
		var authorized bool
		if err = tx.QueryRow(ctx, `SELECT `+resolverGatewayAuthorizedSQL("r", "$3::uuid")+` FROM fqdn_resources r WHERE r.id=$1 AND r.org_id=$2`, w.ResourceID, w.OrgID, failover).Scan(&authorized); err != nil {
			return err
		}
		if !authorized {
			return ErrSuperseded
		}
		gateway = failover
	}
	var config uuid.UUID
	var version int64
	err = tx.QueryRow(ctx, `SELECT id,version FROM fqdn_resolver_context_configs WHERE org_id=$1 AND site_id=$2 AND gateway_id=$3 AND state='active' FOR UPDATE`, w.OrgID, site, gateway).Scan(&config, &version)
	if errors.Is(err, pgx.ErrNoRows) {
		config = uuid.Nil
	} else if err != nil {
		return err
	}
	if w.ResolverConfig.valid() {
		wanted, parseErr := uuid.Parse(w.ResolverConfig.ID)
		if parseErr != nil || config == uuid.Nil || wanted != config || version != w.ResolverConfig.Version {
			return ErrSuperseded
		}
	}
	var current int64
	if err = tx.QueryRow(ctx, `SELECT COALESCE(max(generation),0) FROM fqdn_resource_answer_generations WHERE org_id=$1 AND resource_id=$2`, w.OrgID, w.ResourceID).Scan(&current); err != nil {
		return err
	}
	if current != w.ExpectedGeneration {
		return ErrSuperseded
	}
	if err = fn(tx, current+1, site, gateway, config); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func hostAddress(a netip.Addr) string {
	if a.Is4() {
		return a.Unmap().String() + "/32"
	}
	return a.String() + "/128"
}
