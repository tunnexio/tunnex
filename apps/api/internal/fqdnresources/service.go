// Package fqdnresources owns the S21 storage boundary.  It deliberately does
// not resolve DNS or compile policy: Lane 2 consumes only active immutable
// generations after the organization explicitly enables enforcement.
package fqdnresources

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tunnexio/tunnex/apps/api/db/sqlc"
	"github.com/tunnexio/tunnex/apps/api/internal/apierr"
	"github.com/tunnexio/tunnex/apps/api/internal/fqdn"
	"github.com/tunnexio/tunnex/apps/api/internal/fqdnresolver"
)

type Context struct {
	SiteID, GatewayID     uuid.UUID
	SiteName, GatewayName string
	Config                *ResolverConfig
}
type ApplicationIPsecPath struct {
	ConnectionID          uuid.UUID
	ConfigurationRevision int64
}
type Input struct {
	ApplicationIPsecPath *ApplicationIPsecPath
	Name, FQDN, Protocol string
	PortLow, PortHigh    *int
	Label                *string
	Context              *Context
	ExpectedImpactToken  *string
}
type Resource struct {
	ApplicationIPsecPath    *ApplicationIPsecPath
	ID, OrgID               uuid.UUID
	Name, FQDN, Protocol    string
	PortLow, PortHigh       *int
	Label                   *string
	Context                 *Context
	Generation              *int64
	State                   string
	AnswerCount             int
	EffectiveTTLSeconds     *int
	RefreshedAt, LastGoodAt *time.Time
	CreatedAt, UpdatedAt    time.Time
	ResolverProfile         *ResolverProfileSelection
	// ArchivedAt is set once the resource is archived (D3). An archived
	// resource is unbound, compiles nothing and never resolves again.
	ArchivedAt *time.Time
	// DroppedAddresses are the answers the resolver refused on the latest
	// outcome (D1, F4): outside the approved ranges or Tunnex-owned.
	DroppedAddresses []string
	// HasHistory is true once the resource has resolver history (generations
	// or gateway DNS requests): deleting it archives instead (D3).
	HasHistory bool
	// ResolvedByGateway is the gateway that produced the active generation:
	// the selected one, or (D17) a failover gateway of the same site.
	ResolvedByGateway *GatewayRef
	// Updating is true while a lookup the administrator caused is running
	// (D25): an unexpired pending gateway DNS request that uses a different
	// resolver configuration than the active answers (a DNS profile edit), or
	// that follows a hostname, ports or gateway edit (latest generation
	// withdrawn as resource_edited). A routine refresh is not an update. The
	// state still says whether access works meanwhile.
	Updating bool
	// Projection inputs are deliberately private: List/Get/Detail share these
	// facts so their public health claim cannot drift from compiler eligibility.
	latestGenerationID *uuid.UUID
	latestState        *string
	latestFailure      *string
	latestResolvedAt   *time.Time
	latestTTL          *time.Duration
	generationEligible bool
	resolverConfigured bool
	refusedNow         []string
}

// Limits shared with the console and openapi (D14). Counted in characters.
const (
	MaxNameLength  = 100
	MaxLabelLength = 60
)

type GatewayRef struct {
	ID   uuid.UUID
	Name string
}

type ResolverProfileSelection struct {
	ID                                uuid.UUID
	Name, ProviderHint, MatchedSuffix string
	ConfigVersion                     int64
}
type Impact struct {
	ReferencingRuleCount int
	ReferencingRuleIDs   []uuid.UUID
	// ReferencingRules names the same rules (D24): source kind and name.
	ReferencingRules             []RuleReference
	RuleIDsTruncated             bool
	GenerationWithdrawalRequired bool
}
type RuleReference struct {
	ID         uuid.UUID
	SourceKind string
	// SourceName is the rule's readable source (group, user, site, CIDR,
	// device or agent group name). Rules have no name of their own.
	SourceName string
	Enabled    bool
}
type AuditProjection struct {
	LatestEventAt *time.Time
}
type Detail struct {
	Resource             Resource
	ActiveAnswers        []string
	StatusSource         string
	ObservedAt           *time.Time
	FreshUntilAt         *time.Time
	ServerReason         *string
	NextAction           string
	ResolverReady        bool
	ReferencingRuleCount int
	ReferencingRules     []RuleReference
	ReferencesTruncated  bool
	Audit                AuditProjection
}
type MutationPreview struct {
	Impact
	EnforcementInputsChanged bool
	MutationAllowed          bool
	RefusalReason            *string
	ExpectedImpactToken      *string
}
type SettingImpact struct {
	Enabled                   bool
	EnforcementReadyRuleCount int
	EnforcementReadyRuleIDs   []uuid.UUID
	RuleIDsTruncated          bool
	ExpectedImpactToken       *string
	fingerprint               string
}

type Service struct{ pool *pgxpool.Pool }

func New(pool *pgxpool.Pool) *Service { return &Service{pool: pool} }

func valid(in *Input) error {
	if p := in.ApplicationIPsecPath; p != nil && (p.ConnectionID == uuid.Nil || p.ConfigurationRevision != 1 || in.Context == nil || (in.Protocol != "tcp" && in.Protocol != "udp") || in.PortLow == nil || in.PortHigh == nil || *in.PortLow < 1 || *in.PortHigh < *in.PortLow) {
		return apierr.BadRequest("fqdn_application_path_unavailable", "application path requires an AWS BGP connection revision and selected resolver context")
	}
	n, err := fqdn.Normalize(in.FQDN)
	if err != nil {
		return apierr.BadRequest("invalid_fqdn", "fqdn must be an exact normalized hostname")
	}
	in.FQDN = n
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || utf8.RuneCountInString(in.Name) > MaxNameLength {
		return apierr.BadRequest("invalid_request", "Name must be 1 to 100 characters.")
	}
	if in.Label != nil && utf8.RuneCountInString(*in.Label) > MaxLabelLength {
		return apierr.BadRequest("invalid_request", "Label must be at most 60 characters.")
	}
	if in.Protocol != "any" && in.Protocol != "tcp" && in.Protocol != "udp" {
		return apierr.BadRequest("invalid_request", "protocol must be any, tcp, or udp")
	}
	if in.Protocol == "any" && (in.PortLow != nil || in.PortHigh != nil) {
		return apierr.BadRequest("invalid_request", "ports require tcp or udp")
	}
	if (in.PortLow == nil) != (in.PortHigh == nil) {
		return apierr.BadRequest("invalid_request", "port_low and port_high must be set together (both or neither)")
	}
	if in.PortLow != nil && (*in.PortLow < 1 || *in.PortLow > 65535) || in.PortHigh != nil && (*in.PortHigh < 1 || *in.PortHigh > 65535) || in.PortLow != nil && in.PortHigh != nil && *in.PortLow > *in.PortHigh {
		return apierr.BadRequest("invalid_request", "invalid port range")
	}
	return nil
}

func (s *Service) Create(ctx context.Context, org uuid.UUID, in Input, actor uuid.UUID, actorSystem, cause string) (Resource, error) {
	if err := valid(&in); err != nil {
		return Resource{}, err
	}
	var id uuid.UUID
	var site, gateway *uuid.UUID
	if in.Context != nil {
		site, gateway = &in.Context.SiteID, &in.Context.GatewayID
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return Resource{}, err
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	if err := lockOrg(ctx, tx, org); err != nil {
		return Resource{}, err
	}
	if err := validateApplicationPath(ctx, tx, org, in); err != nil {
		return Resource{}, err
	}
	appID, appRevision := applicationPathValues(in.ApplicationIPsecPath)
	err = tx.QueryRow(ctx, `INSERT INTO fqdn_resources (org_id,name,fqdn,protocol,port_low,port_high,label,resolver_site_id,resolver_node_id,application_ipsec_connection_id,application_ipsec_configuration_revision) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) RETURNING id`, org, in.Name, in.FQDN, in.Protocol, in.PortLow, in.PortHigh, in.Label, site, gateway, appID, appRevision).Scan(&id)
	if err != nil {
		return Resource{}, writeErr(err)
	}
	if err := writeAudit(ctx, tx, org, actor, actorSystem, cause, "fqdn_resource.created", id, map[string]any{"intent": "create", "outcome": "succeeded", "fqdn": in.FQDN}); err != nil {
		return Resource{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Resource{}, err
	}
	return s.Get(ctx, org, id)
}
func (s *Service) Update(ctx context.Context, org, id uuid.UUID, in Input, actor uuid.UUID, actorSystem, cause string) (Resource, error) {
	if err := valid(&in); err != nil {
		return Resource{}, err
	}
	var site, gateway *uuid.UUID
	if in.Context != nil {
		site, gateway = &in.Context.SiteID, &in.Context.GatewayID
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return Resource{}, err
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	if err := lockOrg(ctx, tx, org); err != nil {
		return Resource{}, err
	}
	var current Resource
	if current, err = scan(tx.QueryRow(ctx, resourceQuery+` WHERE r.org_id=$1 AND r.id=$2 FOR UPDATE OF r`, org, id)); err != nil {
		if err == pgx.ErrNoRows {
			return Resource{}, apierr.NotFound("fqdn_resource_not_found", "FQDN resource not found")
		}
		return Resource{}, err
	}
	if current.ArchivedAt != nil {
		return Resource{}, apierr.Conflict("fqdn_resource_archived", "This hostname is archived and cannot be changed. Add it again as a new hostname.")
	}
	changed := current.FQDN != in.FQDN || current.Protocol != in.Protocol || !samePorts(current.PortLow, in.PortLow) || !samePorts(current.PortHigh, in.PortHigh) || !sameContext(current.Context, in.Context) || !sameApplicationPath(current.ApplicationIPsecPath, in.ApplicationIPsecPath)
	if changed {
		impact, e := impactFor(ctx, tx, org, id)
		if e != nil {
			return Resource{}, e
		}
		token := mutationToken(current, in, impact)
		if in.ExpectedImpactToken == nil || *in.ExpectedImpactToken != token {
			return Resource{}, apierr.Conflict("fqdn_resource_stale_preview", "the impact preview is missing or stale; read a new preview and confirm it")
		}
		if reason := mutationRefusal(current, impact); reason != nil {
			return Resource{}, apierr.Conflict("fqdn_resource_mutation_refused", *reason)
		}
		// D4: the active answers belong to the old hostname, ports or gateway.
		// The policy snapshot reads those live from this row, so the generation
		// is withdrawn in this transaction and a new resolve starts.
		if _, e := withdrawActive(ctx, tx, org, id, failureResourceEdited); e != nil {
			return Resource{}, e
		}
	}
	if err := validateApplicationPath(ctx, tx, org, in); err != nil {
		return Resource{}, err
	}
	appID, appRevision := applicationPathValues(in.ApplicationIPsecPath)
	ct, err := tx.Exec(ctx, `UPDATE fqdn_resources SET name=$3,fqdn=$4,protocol=$5,port_low=$6,port_high=$7,label=$8,resolver_site_id=$9,resolver_node_id=$10,application_ipsec_connection_id=$11,application_ipsec_configuration_revision=$12 WHERE id=$1 AND org_id=$2`, id, org, in.Name, in.FQDN, in.Protocol, in.PortLow, in.PortHigh, in.Label, site, gateway, appID, appRevision)
	if err != nil {
		return Resource{}, writeErr(err)
	}
	if ct.RowsAffected() == 0 {
		return Resource{}, apierr.NotFound("fqdn_resource_not_found", "FQDN resource not found")
	}
	if err := writeAudit(ctx, tx, org, actor, actorSystem, cause, "fqdn_resource.updated", id, map[string]any{"intent": "update", "outcome": "succeeded", "fqdn": in.FQDN}); err != nil {
		return Resource{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Resource{}, err
	}
	return s.Get(ctx, org, id)
}
func (s *Service) List(ctx context.Context, org uuid.UUID) ([]Resource, error) {
	var out []Resource
	err := s.readSnapshot(ctx, func(tx pgx.Tx) error {
		var err error
		out, err = list(ctx, tx, org)
		return err
	})
	return out, err
}

func list(ctx context.Context, q resolverConfigQuerier, org uuid.UUID) ([]Resource, error) {
	e, err := loadEligibility(ctx, q, org)
	if err != nil {
		return nil, err
	}
	// Archived resources leave lists and pickers (D3).
	rows, err := q.Query(ctx, resourceQuery+` WHERE r.org_id=$1 AND r.archived_at IS NULL ORDER BY r.created_at`, org)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Resource{}
	for rows.Next() {
		r, err := scan(rows)
		if err != nil {
			return nil, err
		}
		projectState(&r, e)
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	for i := range out {
		if out[i].Context == nil {
			continue
		}
		config, err := resolverConfig(ctx, q, org, out[i].Context.SiteID, out[i].Context.GatewayID)
		if err != nil {
			if isResolverConfigNotFound(err) {
				markUnconfigured(&out[i])
				continue // Bound-but-unconfigured is intentionally visible and fail-closed.
			}
			return nil, err
		}
		if out[i].resolverConfigured {
			out[i].Context.Config = &config
		}
	}
	return out, nil
}
func (s *Service) Get(ctx context.Context, org, id uuid.UUID) (Resource, error) {
	var r Resource
	err := s.readSnapshot(ctx, func(tx pgx.Tx) error {
		var err error
		r, err = get(ctx, tx, org, id)
		return err
	})
	return r, err
}

func get(ctx context.Context, q resolverConfigQuerier, org, id uuid.UUID) (Resource, error) {
	r, err := scan(q.QueryRow(ctx, resourceQuery+` WHERE r.org_id=$1 AND r.id=$2`, org, id))
	if err == pgx.ErrNoRows {
		return Resource{}, apierr.NotFound("fqdn_resource_not_found", "FQDN resource not found")
	}
	if err != nil {
		return r, err
	}
	e, err := loadEligibility(ctx, q, org)
	if err != nil {
		return r, err
	}
	projectState(&r, e)
	if r.Context == nil {
		return r, nil
	}
	config, configErr := resolverConfig(ctx, q, org, r.Context.SiteID, r.Context.GatewayID)
	if configErr != nil && !isResolverConfigNotFound(configErr) {
		return r, configErr
	}
	if configErr == nil && r.resolverConfigured {
		r.Context.Config = &config
	}
	return r, nil
}

// readSnapshot keeps a public projection internally coherent without taking
// the organization writer lock. PostgreSQL establishes the repeatable-read
// snapshot at its first statement and all later component reads share it.
func (s *Service) readSnapshot(ctx context.Context, read func(pgx.Tx) error) error {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	if err := read(tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func markUnconfigured(r *Resource) {
	r.State = "unconfigured"
	r.Generation = nil
	r.AnswerCount = 0
	r.EffectiveTTLSeconds = nil
	r.RefreshedAt = nil
}

func isResolverConfigNotFound(err error) bool {
	var e *apierr.Error
	return errors.As(err, &e) && e.Code == "fqdn_resolver_config_not_found"
}
func (s *Service) Impact(ctx context.Context, org, id uuid.UUID) (Impact, error) {
	return impactFor(ctx, s.pool, org, id)
}

type queryRower interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

func impactFor(ctx context.Context, q resolverConfigQuerier, org, id uuid.UUID) (i Impact, err error) {
	err = q.QueryRow(ctx, `SELECT (SELECT count(*) FROM policy_rules p WHERE p.org_id=$1 AND p.dst_kind='fqdn_resource' AND p.dst_fqdn_resource_id=$2), COALESCE(ARRAY(SELECT p.id FROM policy_rules p WHERE p.org_id=$1 AND p.dst_kind='fqdn_resource' AND p.dst_fqdn_resource_id=$2 ORDER BY p.id LIMIT 32), ARRAY[]::uuid[]), EXISTS(SELECT 1 FROM fqdn_resource_answer_generations g WHERE g.org_id=$1 AND g.resource_id=$2 AND `+fqdnresolver.SnapshotEligibleSQL+`) FROM fqdn_resources r WHERE r.org_id=$1 AND r.id=$2`, org, id).Scan(&i.ReferencingRuleCount, &i.ReferencingRuleIDs, &i.GenerationWithdrawalRequired)
	if err == pgx.ErrNoRows {
		return i, apierr.NotFound("fqdn_resource_not_found", "FQDN resource not found")
	}
	if err != nil {
		return i, err
	}
	i.RuleIDsTruncated = i.ReferencingRuleCount > len(i.ReferencingRuleIDs)
	i.ReferencingRules, err = ruleReferences(ctx, q, org, id, 32)
	return i, err
}

// Detail projects only stored, bounded facts. It never resolves DNS or turns a
// missing projection into an empty/healthy claim.
func (s *Service) Detail(ctx context.Context, org, id uuid.UUID) (Detail, error) {
	var d Detail
	err := s.readSnapshot(ctx, func(tx pgx.Tx) error {
		var err error
		d, err = detail(ctx, tx, org, id)
		return err
	})
	return d, err
}

func detail(ctx context.Context, q resolverConfigQuerier, org, id uuid.UUID) (Detail, error) {
	r, err := get(ctx, q, org, id)
	if err != nil {
		return Detail{}, err
	}
	d := Detail{Resource: r, StatusSource: "resource_configuration", NextAction: "edit_resource", ActiveAnswers: []string{}, ReferencingRules: []RuleReference{}}
	if r.Context != nil {
		d.StatusSource, d.NextAction = "resolver_configuration", "configure_resolver"
		d.ResolverReady = r.Context.Config != nil
		if d.ResolverReady {
			d.NextAction = "wait_for_resolution"
		}
	}
	if r.latestState != nil {
		d.StatusSource, d.ObservedAt, d.ServerReason = "latest_generation", r.latestResolvedAt, r.latestFailure
		if r.State == "healthy" {
			d.StatusSource, d.NextAction = "active_generation", "refresh"
			if r.latestTTL != nil && r.latestResolvedAt != nil {
				fresh := r.latestResolvedAt.Add(*r.latestTTL)
				d.FreshUntilAt = &fresh
				if time.Now().Before(fresh) {
					d.NextAction = "none"
				}
			}
			rows, e := q.Query(ctx, `SELECT host(address)::text FROM fqdn_resource_generation_answers WHERE org_id=$1 AND generation_id=$2 ORDER BY family(address), host(address) LIMIT 32`, org, *r.latestGenerationID)
			if e != nil {
				return Detail{}, e
			}
			for rows.Next() {
				var address string
				if e = rows.Scan(&address); e != nil {
					rows.Close()
					return Detail{}, e
				}
				if !slices.Contains(r.refusedNow, address) {
					d.ActiveAnswers = append(d.ActiveAnswers, address)
				}
			}
			if e = rows.Err(); e != nil {
				rows.Close()
				return Detail{}, e
			}
			rows.Close()
		}
	}
	// A raw generation remains diagnostic truth even when it is not eligible to
	// compile. Only healthy gets addresses/freshness; all other states fail closed.
	if r.State == "resolving" {
		d.NextAction = "wait_for_resolution"
	}
	if r.State == "unconfigured" {
		d.StatusSource, d.NextAction = "resolver_configuration", "configure_resolver"
	}
	if r.State == "stale" {
		d.NextAction = "review_resolver"
	}
	if r.State == "failed" || r.State == "nxdomain" {
		d.NextAction = "refresh"
	}
	switch r.State {
	case stateWaitingForFQDN:
		d.StatusSource, d.NextAction = "resource_configuration", "enable_fqdn_access"
	case stateOutsideApproved:
		d.NextAction = "review_dns_records"
	case stateArchived:
		d.StatusSource, d.NextAction, d.ResolverReady = "resource_configuration", "none", false
	}
	if err = q.QueryRow(ctx, `SELECT count(*) FROM policy_rules WHERE org_id=$1 AND dst_kind='fqdn_resource' AND dst_fqdn_resource_id=$2`, org, id).Scan(&d.ReferencingRuleCount); err != nil {
		return Detail{}, err
	}
	if d.ReferencingRules, err = ruleReferences(ctx, q, org, id, 32); err != nil {
		return Detail{}, err
	}
	d.ReferencesTruncated = d.ReferencingRuleCount > len(d.ReferencingRules)
	if err = q.QueryRow(ctx, `SELECT max(created_at) FROM audit_logs WHERE org_id=$1 AND target_type='fqdn_resource' AND target_id=$2`, org, id.String()).Scan(&d.Audit.LatestEventAt); err != nil {
		return Detail{}, err
	}
	return d, nil
}

// ruleReferences lists the rules naming a resource with a readable source,
// because a rule has no name of its own and a UUID tells an administrator
// nothing.
func ruleReferences(ctx context.Context, q interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}, org, id uuid.UUID, limit int) ([]RuleReference, error) {
	rows, err := q.Query(ctx, `SELECT p.id,p.src_kind,NOT p.disabled,COALESCE(ug.name,NULLIF(u.name,''),u.email,s.name,p.src_cidr,d.name,ag.name,'') FROM policy_rules p LEFT JOIN user_groups ug ON ug.id=p.src_group_id LEFT JOIN users u ON u.id=p.src_user_id LEFT JOIN sites s ON s.id=p.src_site_id LEFT JOIN devices d ON d.id=p.src_device_id LEFT JOIN agent_groups ag ON ag.id=p.src_agent_group_id WHERE p.org_id=$1 AND p.dst_kind='fqdn_resource' AND p.dst_fqdn_resource_id=$2 ORDER BY p.id LIMIT $3`, org, id, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RuleReference{}
	for rows.Next() {
		var ref RuleReference
		if err := rows.Scan(&ref.ID, &ref.SourceKind, &ref.Enabled, &ref.SourceName); err != nil {
			return nil, err
		}
		out = append(out, ref)
	}
	return out, rows.Err()
}

// describeRules is the plain sentence fragment naming rules ("the rule from
// group Engineering and 2 more").
func describeRules(refs []RuleReference, total int) string {
	kind := map[string]string{"group": "group", "user": "user", "site": "site", "cidr": "address range", "agent": "device", "agent_group": "agent group"}
	parts := make([]string, 0, 3)
	for i, ref := range refs {
		if i == 3 {
			break
		}
		name := ref.SourceName
		if name == "" {
			name = ref.ID.String()
		}
		parts = append(parts, "the rule from "+kind[ref.SourceKind]+" "+name)
	}
	out := strings.Join(parts, ", ")
	if more := total - len(parts); more > 0 {
		out += " and " + strconv.Itoa(more) + " more"
	}
	return out
}

func (s *Service) Preview(ctx context.Context, org, id uuid.UUID, in Input) (MutationPreview, error) {
	if err := valid(&in); err != nil {
		return MutationPreview{}, err
	}
	current, err := s.Get(ctx, org, id)
	if err != nil {
		return MutationPreview{}, err
	}
	impact, err := s.Impact(ctx, org, id)
	if err != nil {
		return MutationPreview{}, err
	}
	changed := current.FQDN != in.FQDN || current.Protocol != in.Protocol || !samePorts(current.PortLow, in.PortLow) || !samePorts(current.PortHigh, in.PortHigh) || !sameContext(current.Context, in.Context) || !sameApplicationPath(current.ApplicationIPsecPath, in.ApplicationIPsecPath)
	p := MutationPreview{Impact: impact, EnforcementInputsChanged: changed, MutationAllowed: true}
	if current.ArchivedAt != nil {
		reason := "This hostname is archived and cannot be changed. Add it again as a new hostname."
		p.MutationAllowed, p.RefusalReason = false, &reason
		return p, nil
	}
	if changed {
		token := mutationToken(current, in, impact)
		p.ExpectedImpactToken = &token
		if reason := mutationRefusal(current, impact); reason != nil {
			p.MutationAllowed, p.RefusalReason = false, reason
		}
	}
	return p, nil
}

// mutationRefusal is the one remaining refusal for an enforcement edit. Since
// D4 an edit withdraws the active generation and rules follow the new
// hostname. The AWS IPsec application path is unchanged by this story: its
// database guard still requires the rules to be removed before rebinding.
func mutationRefusal(current Resource, impact Impact) *string {
	if current.ApplicationIPsecPath != nil && impact.ReferencingRuleCount > 0 {
		reason := "This hostname is reached over an AWS IPsec connection. Remove it from its rules before changing the hostname, ports or gateway."
		return &reason
	}
	return nil
}

func samePorts(a, b *int) bool { return (a == nil && b == nil) || (a != nil && b != nil && *a == *b) }
func sameContext(a, b *Context) bool {
	return (a == nil && b == nil) || (a != nil && b != nil && a.SiteID == b.SiteID && a.GatewayID == b.GatewayID)
}

func (s *Service) SettingImpact(ctx context.Context, org uuid.UUID) (SettingImpact, error) {
	enabled, err := s.Setting(ctx, org)
	if err != nil {
		return SettingImpact{}, err
	}
	return settingImpactFor(ctx, s.pool, org, enabled)
}
func settingImpactFor(ctx context.Context, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
	Query(context.Context, string, ...any) (pgx.Rows, error)
}, org uuid.UUID, enabled bool) (SettingImpact, error) {
	out := SettingImpact{Enabled: enabled, EnforcementReadyRuleIDs: []uuid.UUID{}}
	if err := q.QueryRow(ctx, `SELECT count(*) FROM (`+eligibleRuleIDsSQL()+`) eligible`, org).Scan(&out.EnforcementReadyRuleCount); err != nil {
		return out, err
	}
	rows, err := q.Query(ctx, eligibleRuleIDsSQL()+` ORDER BY id LIMIT 32`, org)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var id uuid.UUID
		if err = rows.Scan(&id); err != nil {
			return out, err
		}
		out.EnforcementReadyRuleIDs = append(out.EnforcementReadyRuleIDs, id)
	}
	if err = rows.Err(); err != nil {
		return out, err
	}
	out.RuleIDsTruncated = out.EnforcementReadyRuleCount > len(out.EnforcementReadyRuleIDs)
	if err = q.QueryRow(ctx, `SELECT COALESCE(array_agg(DISTINCT p.id::text || ':' || g.id::text || ':' || g.resolver_config_id::text ORDER BY p.id::text || ':' || g.id::text || ':' || g.resolver_config_id::text)::text, '') FROM policy_rules p JOIN fqdn_resources r ON r.id=p.dst_fqdn_resource_id AND r.org_id=p.org_id JOIN fqdn_resource_answer_generations g ON g.org_id=p.org_id AND g.resource_id=p.dst_fqdn_resource_id AND `+fqdnresolver.SnapshotEligibleSQL+` WHERE p.org_id=$1 AND p.dst_kind='fqdn_resource' AND NOT p.disabled AND (p.expires_at IS NULL OR p.expires_at > now())`, org).Scan(&out.fingerprint); err != nil {
		return out, err
	}
	token := settingToken(out)
	out.ExpectedImpactToken = &token
	return out, nil
}
func eligibleRuleIDsSQL() string {
	return `SELECT DISTINCT p.id FROM policy_rules p JOIN fqdn_resources r ON r.id=p.dst_fqdn_resource_id AND r.org_id=p.org_id JOIN fqdn_resource_answer_generations g ON g.org_id=p.org_id AND g.resource_id=p.dst_fqdn_resource_id AND ` + fqdnresolver.SnapshotEligibleSQL + ` WHERE p.org_id=$1 AND p.dst_kind='fqdn_resource' AND NOT p.disabled AND (p.expires_at IS NULL OR p.expires_at > now())`
}

func mutationToken(current Resource, in Input, impact Impact) string {
	return token("resource", current.ID, current.UpdatedAt.UTC().Format(time.RFC3339Nano), in.FQDN, in.Protocol, portToken(in.PortLow), portToken(in.PortHigh), contextToken(in.Context), in.ApplicationIPsecPath, impact.ReferencingRuleCount, impact.ReferencingRuleIDs, impact.RuleIDsTruncated, impact.GenerationWithdrawalRequired)
}
func settingToken(i SettingImpact) string {
	return token("setting", i.Enabled, i.EnforcementReadyRuleCount, i.EnforcementReadyRuleIDs, i.fingerprint)
}
func contextToken(c *Context) string {
	if c == nil {
		return ""
	}
	return c.SiteID.String() + ":" + c.GatewayID.String()
}
func portToken(port *int) string {
	if port == nil {
		return "nil"
	}
	return strconv.Itoa(*port)
}
func token(parts ...any) string {
	// JSON gives stable scalar and slice encoding; callers must convert pointer
	// values to their semantic representation before reaching this boundary.
	b, err := json.Marshal(parts)
	if err != nil {
		panic("canonical impact token encoding: " + err.Error())
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
func lockOrg(ctx context.Context, tx pgx.Tx, org uuid.UUID) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1::text, 0))`, org)
	return err
}

// Delete removes a resource that never resolved, and archives one with
// resolver history (D3, F1). Archiving withdraws the active generation and
// clears the resolver binding in one transaction, so the scheduler, gateway
// mailbox and policy snapshot (which all join on the binding) stop at once;
// the hostname and name become free for a new resource. A resource still
// named by a rule is refused with those rules described.
// It reports whether the resource was archived (true) or deleted (false).
func (s *Service) Delete(ctx context.Context, org, id, actor uuid.UUID, actorSystem, cause string) (bool, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	if err := lockOrg(ctx, tx, org); err != nil {
		return false, err
	}
	var count int
	var archived *time.Time
	var fqdnName string
	var site, gateway, appConnection *uuid.UUID
	if err := tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM policy_rules WHERE org_id=$1 AND dst_kind='fqdn_resource' AND dst_fqdn_resource_id=$2), archived_at, fqdn, resolver_site_id, resolver_node_id, application_ipsec_connection_id FROM fqdn_resources WHERE org_id=$1 AND id=$2 FOR UPDATE`, org, id).Scan(&count, &archived, &fqdnName, &site, &gateway, &appConnection); err != nil {
		if err == pgx.ErrNoRows {
			return false, apierr.NotFound("fqdn_resource_not_found", "FQDN resource not found")
		}
		return false, err
	}
	if archived != nil {
		return false, apierr.Conflict("fqdn_resource_archived", "This hostname is already archived.")
	}
	if count > 0 {
		refs, err := ruleReferences(ctx, tx, org, id, 3)
		if err != nil {
			return false, err
		}
		return false, apierr.Conflict("fqdn_resource_in_use", "This hostname is used by "+describeRules(refs, count)+". Remove it from those rules first.")
	}
	var historical bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM fqdn_resource_answer_generations WHERE org_id=$1 AND resource_id=$2) OR EXISTS(SELECT 1 FROM fqdn_gateway_dns_requests WHERE org_id=$1 AND resource_id=$2) OR EXISTS(SELECT 1 FROM fqdn_resource_rule_references WHERE org_id=$1 AND resource_id=$2)`, org, id).Scan(&historical); err != nil {
		return false, err
	}
	if !historical {
		ct, err := tx.Exec(ctx, `DELETE FROM fqdn_resources WHERE org_id=$1 AND id=$2`, org, id)
		if err != nil {
			return false, writeErr(err)
		}
		if ct.RowsAffected() == 0 {
			return false, apierr.NotFound("fqdn_resource_not_found", "FQDN resource not found")
		}
		if err := writeAudit(ctx, tx, org, actor, actorSystem, cause, "fqdn_resource.deleted", id, map[string]any{"intent": "delete", "outcome": "succeeded", "fqdn": fqdnName}); err != nil {
			return false, err
		}
		return false, tx.Commit(ctx)
	}
	withdrawn, err := withdrawActive(ctx, tx, org, id, failureArchived)
	if err != nil {
		return false, err
	}
	if _, err := tx.Exec(ctx, `UPDATE fqdn_resources SET archived_at=now(),resolver_site_id=NULL,resolver_node_id=NULL,application_ipsec_connection_id=NULL,application_ipsec_configuration_revision=NULL WHERE org_id=$1 AND id=$2`, org, id); err != nil {
		return false, writeErr(err)
	}
	meta := map[string]any{"intent": "archive", "outcome": "succeeded", "fqdn": fqdnName, "generation_withdrawn": withdrawn}
	if site != nil && gateway != nil {
		meta["site_id"], meta["gateway_id"] = site.String(), gateway.String()
	}
	if appConnection != nil {
		meta["application_ipsec_connection_id"] = appConnection.String()
	}
	if err := writeAudit(ctx, tx, org, actor, actorSystem, cause, "fqdn_resource.archived", id, meta); err != nil {
		return false, err
	}
	return true, tx.Commit(ctx)
}

// withdrawActive ends the resource's active generation, if any, with a
// service-owned code. Live allows are withdrawn on the next policy compile.
func withdrawActive(ctx context.Context, tx pgx.Tx, org, id uuid.UUID, code string) (bool, error) {
	ct, err := tx.Exec(ctx, `UPDATE fqdn_resource_answer_generations SET state='withdrawn',ended_at=clock_timestamp(),failure_code=$3 WHERE org_id=$1 AND resource_id=$2 AND state='active'`, org, id, code)
	if err != nil {
		return false, writeErr(err)
	}
	return ct.RowsAffected() > 0, nil
}
func (s *Service) Setting(ctx context.Context, org uuid.UUID) (bool, error) {
	var enabled bool
	err := s.pool.QueryRow(ctx, `SELECT fqdn_resources_enabled FROM organizations WHERE id=$1 AND deleted_at IS NULL`, org).Scan(&enabled)
	if err == pgx.ErrNoRows {
		return false, apierr.NotFound("organization_not_found", "organization not found")
	}
	return enabled, err
}
func (s *Service) SetSetting(ctx context.Context, org uuid.UUID, enabled bool, expectedImpactToken *string, actor uuid.UUID, actorSystem, cause string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	if err := lockOrg(ctx, tx, org); err != nil {
		return err
	}
	if enabled {
		var current bool
		if err := tx.QueryRow(ctx, `SELECT fqdn_resources_enabled FROM organizations WHERE id=$1 AND deleted_at IS NULL FOR UPDATE`, org).Scan(&current); err == pgx.ErrNoRows {
			return apierr.NotFound("organization_not_found", "organization not found")
		} else if err != nil {
			return err
		}
		impact, err := settingImpactFor(ctx, tx, org, current)
		if err != nil {
			return err
		}
		if expectedImpactToken == nil || *expectedImpactToken != settingToken(impact) {
			return apierr.Conflict("fqdn_resource_stale_preview", "the setting impact preview is missing or stale; read a new preview and confirm it")
		}
	}
	ct, err := tx.Exec(ctx, `UPDATE organizations SET fqdn_resources_enabled=$2,updated_at=now() WHERE id=$1 AND deleted_at IS NULL`, org, enabled)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return apierr.NotFound("organization_not_found", "organization not found")
	}
	if err := writeAudit(ctx, tx, org, actor, actorSystem, cause, "org.fqdn_resources_enabled", org, map[string]any{"intent": "set_enforcement_opt_in", "outcome": "succeeded", "enabled": enabled}); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func writeAudit(ctx context.Context, tx pgx.Tx, org, actor uuid.UUID, actorSystem, cause, action string, target uuid.UUID, meta map[string]any) error {
	if meta == nil {
		meta = map[string]any{}
	}
	if cause != "" {
		meta["cause"] = cause
	}
	b, err := json.Marshal(meta)
	if err != nil {
		return err
	}
	q := sqlc.New(tx)
	targetType := "fqdn_resource"
	if strings.HasPrefix(action, "org.") {
		targetType = "organization"
	}
	if actorSystem != "" {
		as, tt, tid := actorSystem, targetType, target.String()
		_, err = q.InsertSystemAuditLog(ctx, sqlc.InsertSystemAuditLogParams{OrgID: pgtype.UUID{Bytes: org, Valid: true}, ActorSystem: &as, Action: action, TargetType: &tt, TargetID: &tid, Metadata: b})
		return err
	}
	tt, tid := targetType, target.String()
	_, err = q.InsertAuditLog(ctx, sqlc.InsertAuditLogParams{OrgID: pgtype.UUID{Bytes: org, Valid: true}, ActorUserID: pgtype.UUID{Bytes: actor, Valid: actor != uuid.Nil}, Action: action, TargetType: &tt, TargetID: &tid, Metadata: b})
	return err
}

// resourceQuery carries the latest stored lifecycle row. Compiler eligibility
// is not re-derived here: projectState takes it from the policy snapshot's own
// query (fqdnresolver.ActiveGenerationsWithQuery), so the two cannot drift (D7).
const resourceQuery = `SELECT r.id,r.org_id,r.name,r.fqdn,r.protocol,r.port_low,r.port_high,r.label,r.created_at,r.updated_at,s.id,s.name,n.id,n.name,g.id,g.generation,g.state,g.failure_code,g.effective_ttl,g.resolved_at,g.last_good_at,COALESCE((SELECT count(*) FROM fqdn_resource_generation_answers a WHERE a.generation_id=g.id),0), EXISTS(SELECT 1 FROM fqdn_resolver_context_configs c WHERE c.org_id=r.org_id AND c.site_id=r.resolver_site_id AND c.gateway_id=r.resolver_node_id AND c.state='active' AND (EXISTS(SELECT 1 FROM fqdn_resolver_context_endpoints e WHERE e.config_id=c.id AND e.org_id=c.org_id) OR EXISTS(SELECT 1 FROM fqdn_resolver_context_profiles sp WHERE sp.config_id=c.id AND sp.org_id=c.org_id AND jsonb_array_length(COALESCE(to_jsonb(sp)->'static_records','[]'::jsonb))>0))), r.archived_at,(EXISTS(SELECT 1 FROM fqdn_resource_answer_generations h WHERE h.org_id=r.org_id AND h.resource_id=r.id) OR EXISTS(SELECT 1 FROM fqdn_gateway_dns_requests h WHERE h.org_id=r.org_id AND h.resource_id=r.id) OR EXISTS(SELECT 1 FROM fqdn_resource_rule_references h WHERE h.org_id=r.org_id AND h.resource_id=r.id)),COALESCE(ARRAY(SELECT host(d) FROM unnest(g.dropped_addresses) d ORDER BY d),ARRAY[]::text[]),g.resolver_profile_id,p.name,p.provider_hint,COALESCE(g.resolver_match_suffix,''),gc.version,r.application_ipsec_connection_id,r.application_ipsec_configuration_revision,(SELECT x.resolver_node_id FROM fqdn_resource_answer_generations x WHERE x.org_id=r.org_id AND x.resource_id=r.id AND x.state='active'),(SELECT rn.name FROM fqdn_resource_answer_generations x JOIN nodes rn ON rn.id=x.resolver_node_id AND rn.org_id=x.org_id WHERE x.org_id=r.org_id AND x.resource_id=r.id AND x.state='active'),EXISTS(SELECT 1 FROM fqdn_gateway_dns_requests q WHERE q.org_id=r.org_id AND q.resource_id=r.id AND q.state='pending' AND q.deadline>=now() AND (EXISTS(SELECT 1 FROM fqdn_resource_answer_generations x WHERE x.org_id=r.org_id AND x.resource_id=r.id AND x.state='active' AND q.resolver_config_id IS NOT NULL AND q.resolver_config_id<>x.resolver_config_id) OR (g.state='withdrawn' AND g.failure_code='` + failureResourceEdited + `'))) FROM fqdn_resources r LEFT JOIN sites s ON s.id=r.resolver_site_id LEFT JOIN nodes n ON n.id=r.resolver_node_id LEFT JOIN LATERAL (SELECT * FROM fqdn_resource_answer_generations x WHERE x.org_id=r.org_id AND x.resource_id=r.id ORDER BY x.generation DESC LIMIT 1) g ON true LEFT JOIN fqdn_resolver_context_profiles p ON p.id=g.resolver_profile_id AND p.org_id=g.org_id LEFT JOIN fqdn_resolver_context_configs gc ON gc.id=g.resolver_config_id AND gc.org_id=g.org_id`

type scanner interface{ Scan(...any) error }

func scan(row scanner) (Resource, error) {
	var r Resource
	var siteID, gatewayID *uuid.UUID
	var siteName, gatewayName *string
	var ttl *time.Duration
	var refreshed *time.Time
	var profileID *uuid.UUID
	var profileName, profileProvider, matchedSuffix *string
	var profileConfigVersion *int64
	var appID *uuid.UUID
	var appRevision *int64
	var resolvedBy *uuid.UUID
	var resolvedByName *string
	err := row.Scan(&r.ID, &r.OrgID, &r.Name, &r.FQDN, &r.Protocol, &r.PortLow, &r.PortHigh, &r.Label, &r.CreatedAt, &r.UpdatedAt, &siteID, &siteName, &gatewayID, &gatewayName, &r.latestGenerationID, &r.Generation, &r.latestState, &r.latestFailure, &ttl, &refreshed, &r.LastGoodAt, &r.AnswerCount, &r.resolverConfigured, &r.ArchivedAt, &r.HasHistory, &r.DroppedAddresses, &profileID, &profileName, &profileProvider, &matchedSuffix, &profileConfigVersion, &appID, &appRevision, &resolvedBy, &resolvedByName, &r.Updating)
	if err != nil {
		return r, err
	}
	if resolvedBy != nil {
		r.ResolvedByGateway = &GatewayRef{ID: *resolvedBy}
		if resolvedByName != nil {
			r.ResolvedByGateway.Name = *resolvedByName
		}
	}
	if appID != nil && appRevision != nil {
		r.ApplicationIPsecPath = &ApplicationIPsecPath{*appID, *appRevision}
	}
	if siteID != nil && gatewayID != nil {
		r.Context = &Context{SiteID: *siteID, GatewayID: *gatewayID, SiteName: *siteName, GatewayName: *gatewayName}
	}
	if profileID != nil && profileName != nil && profileProvider != nil && profileConfigVersion != nil {
		r.ResolverProfile = &ResolverProfileSelection{ID: *profileID, Name: *profileName, ProviderHint: *profileProvider, ConfigVersion: *profileConfigVersion}
		if matchedSuffix != nil {
			r.ResolverProfile.MatchedSuffix = *matchedSuffix
		}
	}
	r.latestResolvedAt, r.latestTTL = refreshed, ttl
	return r, nil
}

// Withdrawal codes written by this service rather than by the resolver.
const (
	failureResourceEdited  = "resource_edited"
	failureArchived        = "archived"
	failureOutsideApproved = "outside_approved_ranges"
	stateWaitingForFQDN    = "waiting_for_feature"
	stateOutsideApproved   = "outside_approved_ranges"
	stateArchived          = "archived"
)

// eligibility is the compiler's view of one organization: the resources whose
// active generation the policy snapshot would compile, and the org opt-in.
type eligibility struct {
	resources map[uuid.UUID]bool
	enabled   bool
	// refused holds, per eligible resource, the active answers the
	// resolver's answer policy refuses against the CURRENT approved ranges
	// (D19). All refused means nothing opens: outside_approved_ranges.
	refused map[uuid.UUID][]string
	total   map[uuid.UUID]int
}

// loadEligibility runs the policy snapshot's own query on the caller's
// snapshot, so the list can never call a resource healthy that the compiler
// would skip (TTL expiry, revoked gateway, archived/unbound, retired config,
// profile mismatch) and the reverse (D7). The org opt-in gates compilation
// in the compiler; it gates "healthy" here.
func loadEligibility(ctx context.Context, q resolverConfigQuerier, org uuid.UUID) (eligibility, error) {
	out := eligibility{resources: map[uuid.UUID]bool{}, refused: map[uuid.UUID][]string{}, total: map[uuid.UUID]int{}}
	if err := q.QueryRow(ctx, `SELECT fqdn_resources_enabled FROM organizations WHERE id=$1`, org).Scan(&out.enabled); err != nil && err != pgx.ErrNoRows {
		return out, err
	}
	generations, err := fqdnresolver.ActiveGenerationsWithQuery(ctx, q, org)
	if err != nil {
		if ctx.Err() != nil {
			return out, err
		}
		// One malformed generation must not take down the page used to fix it.
		// Nothing is shown healthy (fail closed); the compiler refuses the same row.
		slog.WarnContext(ctx, "fqdn_resource_eligibility_unavailable", "org_id", org, "error", err)
		return out, nil
	}
	for _, g := range generations {
		out.resources[g.ResourceID] = true
		out.total[g.ResourceID] = len(g.Addresses)
		// D19: the resolver's own answer policy, built on this same snapshot.
		policy, err := fqdnresolver.AnswerPolicyForResource(ctx, q, org, g.ResourceID)
		if err != nil {
			return out, err
		}
		_, dropped := policy.Filter(g.Addresses)
		for _, a := range dropped {
			out.refused[g.ResourceID] = append(out.refused[g.ResourceID], a.String())
		}
	}
	return out, nil
}

// projectState is the single place a resource state is decided. Precedence:
// archived > draft > unconfigured > FQDN access off > lifecycle outcome.
// mergeAddresses is the sorted union of two address lists.
func mergeAddresses(a, b []string) []string {
	seen := map[netip.Addr]bool{}
	var addrs []netip.Addr
	for _, raw := range append(append([]string{}, a...), b...) {
		if x, err := netip.ParseAddr(raw); err == nil && !seen[x] {
			seen[x] = true
			addrs = append(addrs, x)
		}
	}
	slices.SortFunc(addrs, func(x, y netip.Addr) int { return x.Compare(y) })
	out := make([]string, len(addrs))
	for i, x := range addrs {
		out[i] = x.String()
	}
	return out
}

func projectState(r *Resource, e eligibility) {
	r.generationEligible = e.resources[r.ID]
	state := "draft"
	switch {
	case r.ArchivedAt != nil:
		state = stateArchived
	case r.Context == nil:
		state = "draft"
	case !r.resolverConfigured:
		state = "unconfigured"
	case !e.enabled:
		state = stateWaitingForFQDN
	default:
		state = "resolving"
		if r.latestState != nil {
			switch *r.latestState {
			case "active":
				switch {
				case r.generationEligible:
					state = "healthy"
				case r.Updating:
					// D25: the active answers no longer authorize traffic (for
					// example their DNS profile was replaced) and the lookup
					// that replaces them is running.
					state = "resolving"
				default:
					state = "stale"
				}
			case "pending":
				state = "resolving"
			case "retired":
				state = "stale"
			case "withdrawn":
				failure := ""
				if r.latestFailure != nil {
					failure = *r.latestFailure
				}
				switch {
				case strings.EqualFold(failure, "NXDOMAIN"):
					state = "nxdomain"
				case failure == failureOutsideApproved:
					state = stateOutsideApproved
				case failure == failureResourceEdited:
					state = "resolving"
				default:
					state = "failed"
				}
			}
		}
	}
	// D19: the resolver's answer policy, applied to the active answers against
	// the current approved ranges, decides what really opens.
	if refusedNow := e.refused[r.ID]; state == "healthy" && len(refusedNow) > 0 {
		r.refusedNow = refusedNow
		r.DroppedAddresses = mergeAddresses(r.DroppedAddresses, refusedNow)
		if len(refusedNow) >= e.total[r.ID] {
			state = stateOutsideApproved
		} else {
			r.AnswerCount = e.total[r.ID] - len(refusedNow)
		}
	}
	r.State = state
	if r.ArchivedAt != nil || r.Context == nil || !e.enabled {
		r.Updating = false
	}
	// A healthy resource keeps the answers refused alongside the accepted ones,
	// so the console can warn about a partial drop.
	if state != stateOutsideApproved && state != "healthy" {
		r.DroppedAddresses = []string{}
	}
	if state != "healthy" {
		r.Generation = nil
		r.AnswerCount = 0
		r.EffectiveTTLSeconds, r.RefreshedAt = nil, nil
	} else if r.latestTTL != nil {
		seconds := int(r.latestTTL.Seconds())
		r.EffectiveTTLSeconds = &seconds
		r.RefreshedAt = r.latestResolvedAt
	}
}

// writeErr turns a database refusal into a code and a plain sentence (D8).
// Driver text never reaches a response; errors that are not database
// refusals pass through unchanged.
func writeErr(err error) error {
	if err == nil {
		return nil
	}
	var pg *pgconn.PgError
	if !errors.As(err, &pg) {
		return err
	}
	switch pg.Code {
	case "23505": // unique_violation
		switch pg.ConstraintName {
		case "fqdn_resources_org_fqdn_live_key", "fqdn_resources_org_id_fqdn_key":
			return apierr.Conflict("fqdn_resource_hostname_in_use", "Another hostname resource already uses this hostname.")
		case "fqdn_resources_org_name_live_key", "fqdn_resources_org_name_key":
			return apierr.Conflict("fqdn_resource_name_in_use", "Another hostname resource already uses this name.")
		case "fqdn_resolver_context_configs_one_active", "fqdn_resolver_context_configs_org_id_site_id_gateway_id_ver_key":
			return apierr.Conflict("fqdn_resolver_config_busy", "Someone else saved this gateway's DNS settings at the same time. Reload and try again.")
		case "fqdn_resolver_context_profile_suffixes_config_id_suffix_key":
			return apierr.Conflict("duplicate_resolver_suffix", "Each DNS zone can belong to only one profile.")
		}
		return apierr.Conflict("fqdn_resource_conflict", "This change conflicts with an existing hostname resource or DNS setting. Reload and try again.")
	case "23503": // foreign_key_violation
		return apierr.Conflict("fqdn_resource_reference_missing", "The selected site, gateway or connection no longer exists. Reload and choose again.")
	case "23514": // check_violation
		if pg.ConstraintName == "fqdn_resources_name_check" {
			return apierr.BadRequest("invalid_request", "Name must be 1 to 100 characters.")
		}
		if pg.ConstraintName == "fqdn_resources_label_check" {
			return apierr.BadRequest("invalid_request", "Label must be at most 60 characters.")
		}
	case "P0001": // raise_exception from an FQDN trigger
		switch msg := pg.Message; {
		case strings.Contains(msg, "32-address limit"):
			return apierr.Conflict("fqdn_resource_answer_limit", "A hostname can have at most 32 addresses.")
		case strings.Contains(msg, "active gateway bound to the selected site"), strings.Contains(msg, "active gateway in the selected site"):
			return apierr.Conflict("fqdn_resolver_gateway_not_in_site", "The selected gateway is not an active gateway of the selected site.")
		case strings.Contains(msg, "withdraw FQDN application authority"):
			return apierr.Conflict("fqdn_resource_mutation_refused", "This hostname is reached over an AWS IPsec connection. Remove it from its rules before changing the hostname, ports or gateway.")
		case strings.Contains(msg, "archived FQDN resource"):
			return apierr.Conflict("fqdn_resource_archived", "This hostname is archived and cannot be changed. Add it again as a new hostname.")
		case strings.Contains(msg, "requires at least one endpoint"):
			return apierr.BadRequest("invalid_resolver_endpoints", "Add at least one DNS server.")
		}
	}
	return apierr.Conflict("fqdn_resource_conflict", "This change could not be saved because it conflicts with the current hostname or DNS settings. Reload and try again.")
}

// DeleteConflict explains why the database refused to delete, unbind or
// re-home a gateway or site that FQDN hostnames still use (D5). It is wired
// into ipsecguard.ResourceConflict, which every gateway and site delete or
// unbind path already calls; any other error passes through unchanged.
// History alone no longer blocks a delete (migration 0263 detaches it).
func DeleteConflict(err error) error {
	var pg *pgconn.PgError
	if err == nil || !errors.As(err, &pg) {
		return err
	}
	if pg.Code == "P0001" {
		if rest, ok := strings.CutPrefix(pg.Message, "fqdn_in_use|"); ok {
			kind, hostnames, _ := strings.Cut(rest, "|")
			if kind == "site" {
				return apierr.Conflict("fqdn_resources_use_site", "These hostnames still resolve through a gateway of this site: "+hostnames+". Archive them, or move them to another site, then try again.")
			}
			return apierr.Conflict("fqdn_resources_use_gateway", "These hostnames still resolve through this gateway: "+hostnames+". Archive them, or choose another gateway for each, then try again.")
		}
		if strings.Contains(pg.Message, "selected by an FQDN resource") {
			return apierr.Conflict("fqdn_resources_use_gateway", "Hostname resources resolve through this gateway. Archive them, or choose another gateway for each, then try again.")
		}
		return err
	}
	if pg.Code != "23503" {
		return err
	}
	switch pg.ConstraintName {
	case "fqdn_resources_org_id_resolver_node_id_fkey":
		return apierr.Conflict("fqdn_resources_use_gateway", "Hostname resources resolve through this gateway. Archive them, or choose another gateway for each, then try again.")
	case "fqdn_resources_resolver_site_id_fkey":
		return apierr.Conflict("fqdn_resources_use_site", "Hostname resources resolve through a gateway of this site. Archive them, or move them to another site, then try again.")
	}
	return err
}
