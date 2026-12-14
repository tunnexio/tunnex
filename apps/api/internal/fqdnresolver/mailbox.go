package fqdnresolver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// GatewayDNSNotifier signals the selected gateway after a request is committed.
// It is a convergence hint only: the durable row is the source of truth, so a
// dropped notification or control-plane failover cannot lose the request.
type GatewayDNSNotifier interface {
	NotifyGatewayDNSRequest(context.Context, uuid.UUID, uuid.UUID)
}

// PostgresGatewayDNSMailbox persists request/response state so any API replica
// can serve the agent's desired-state pull or await its authenticated response.
type PostgresGatewayDNSMailbox struct {
	pool     *pgxpool.Pool
	notifier GatewayDNSNotifier
	poll     time.Duration
	now      func() time.Time
	maxAge   time.Duration
}

func NewPostgresGatewayDNSMailbox(pool *pgxpool.Pool) *PostgresGatewayDNSMailbox {
	return &PostgresGatewayDNSMailbox{pool: pool, poll: 100 * time.Millisecond, now: time.Now, maxAge: GatewayDNSResponseMaxAge}
}

func (m *PostgresGatewayDNSMailbox) WithNotifier(notifier GatewayDNSNotifier) *PostgresGatewayDNSMailbox {
	m.notifier = notifier
	return m
}

func (m *PostgresGatewayDNSMailbox) Enqueue(ctx context.Context, request GatewayDNSRequest) error {
	if m == nil || m.pool == nil || request.RequestID == uuid.Nil || request.Deadline.IsZero() || request.Deadline.Before(m.now()) || !validGatewayDNSResolverConfig(request) {
		return ErrGatewayDNSRPCMalformed
	}
	types, err := json.Marshal(request.RecordTypes)
	if err != nil {
		return err
	}
	endpoints, err := json.Marshal(request.ResolverEndpoints)
	if err != nil {
		return err
	}
	var path []byte
	if request.ResolverIPsecPath != nil {
		path, err = json.Marshal(request.ResolverIPsecPath)
		if err != nil {
			return err
		}
	}

	inserted := false
	err = retryFQDNSerialization(ctx, func() error {
		if request.Deadline.Before(m.now()) {
			return ErrGatewayDNSRPCMalformed
		}
		return nil
	}, func() error {
		tx, err := m.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback(ctx) }()
		// Match generation publication/withdrawal and runtime policy ordering.
		// Otherwise this transaction can hold the joined node/site rows while
		// waiting for a config held by a generation INSERT needing their FK locks.
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1::text, 0))`, request.OrgID); err != nil {
			return err
		}
		if err := validateCurrentMailboxContext(ctx, tx, request); err != nil {
			return err
		}
		command, err := tx.Exec(ctx, `
INSERT INTO fqdn_gateway_dns_requests
  (request_id,protocol_version,org_id,resource_id,site_id,gateway_id,resolver_config_id,resolver_config_version,resolver_profile_id,resolver_match_suffix,resolver_endpoints,hostname,record_types,deadline,state,resolver_ipsec_path,resolver_kind,application_desired_revision)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,NULLIF($10,''),$11,$12,$13,$14,'pending',$15,$16,NULLIF($17,0))
ON CONFLICT (request_id) DO NOTHING`, request.RequestID, request.Version, request.OrgID, request.ResourceID, request.SiteID, request.GatewayID, request.ResolverConfigID, request.ResolverConfigVersion, request.ResolverProfileID, request.ResolverMatchSuffix, endpoints, request.Hostname, types, request.Deadline, path, request.ResolverKind, request.ApplicationDesiredRevision)
		if err != nil {
			return err
		}
		if err := tx.Commit(ctx); err != nil {
			return err
		}
		inserted = command.RowsAffected() == 1
		return nil
	})
	if err == nil && inserted && m.notifier != nil {
		m.notifier.NotifyGatewayDNSRequest(ctx, request.OrgID, request.GatewayID)
	}
	return err
}

// PendingForGateway is consumed by the authenticated selected gateway through
// desired state. It never returns a request for another organization/gateway
// and marks expired pending work before reading, so a reconnect cannot revive
// an old request.
func (m *PostgresGatewayDNSMailbox) PendingForGateway(ctx context.Context, orgID, gatewayID uuid.UUID, limit int) ([]GatewayDNSRequest, error) {
	if m == nil || m.pool == nil || orgID == uuid.Nil || gatewayID == uuid.Nil || limit <= 0 {
		return nil, nil
	}
	// Do not hand a reconnecting gateway an old resolver endpoint revision. A
	// request is deliverable only while its resource still selects this exact
	// active configuration. This guards the pull path itself, not merely the
	// later completion check, so endpoint replacement/removal fails closed
	// before the gateway can query a retired resolver.
	if _, err := m.pool.Exec(ctx, `
UPDATE fqdn_gateway_dns_requests q
SET state='expired',expired_at=now()
WHERE q.org_id=$1 AND q.gateway_id=$2 AND q.state='pending'
  AND (
    q.deadline < now()
    OR NOT EXISTS (
      SELECT 1
      FROM fqdn_resources r
      JOIN fqdn_resolver_context_configs c
        ON c.id=q.resolver_config_id AND c.org_id=q.org_id
       AND c.state='active' AND c.version=q.resolver_config_version
       AND c.site_id=q.site_id AND c.gateway_id=q.gateway_id
      WHERE r.id=q.resource_id AND r.org_id=q.org_id
        AND r.resolver_site_id=q.site_id AND `+resolverGatewayAuthorizedSQL("r", "q.gateway_id")+`
        AND EXISTS (
          SELECT 1 FROM fqdn_resolver_context_profiles p
          WHERE p.id=q.resolver_profile_id AND p.config_id=c.id AND p.org_id=q.org_id
            AND (p.ipsec_connection_id IS NULL OR fqdn_ipsec_resolver_profile_valid(p.id,p.org_id))
        )
    )
  )`, orgID, gatewayID); err != nil {
		return nil, err
	}
	rows, err := m.pool.Query(ctx, `
SELECT request_id,protocol_version,org_id,resource_id,site_id,gateway_id,resolver_config_id,resolver_config_version,resolver_profile_id,COALESCE(resolver_match_suffix,''),resolver_endpoints,hostname,record_types,deadline,resolver_ipsec_path,resolver_kind,COALESCE(application_desired_revision,0)
FROM fqdn_gateway_dns_requests
WHERE org_id=$1 AND gateway_id=$2 AND state='pending' AND deadline>=now() AND (resolver_kind='' OR EXISTS(SELECT 1 FROM fqdn_resources r WHERE r.id=resource_id AND r.org_id=$1 AND application_desired_revision=(SELECT desired_revision FROM ipsec_connections WHERE id=r.application_ipsec_connection_id) AND fqdn_application_ipsec_path_valid(r.org_id,r.resolver_site_id,r.resolver_node_id,r.application_ipsec_connection_id,r.application_ipsec_configuration_revision)))
ORDER BY created_at,request_id LIMIT $3`, orgID, gatewayID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []GatewayDNSRequest
	for rows.Next() {
		var request GatewayDNSRequest
		var types, endpoints, path []byte
		if err := rows.Scan(&request.RequestID, &request.Version, &request.OrgID, &request.ResourceID, &request.SiteID, &request.GatewayID, &request.ResolverConfigID, &request.ResolverConfigVersion, &request.ResolverProfileID, &request.ResolverMatchSuffix, &endpoints, &request.Hostname, &types, &request.Deadline, &path, &request.ResolverKind, &request.ApplicationDesiredRevision); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(types, &request.RecordTypes); err != nil {
			return nil, fmt.Errorf("decode persisted DNS RPC record types: %w", err)
		}
		if err := json.Unmarshal(endpoints, &request.ResolverEndpoints); err != nil {
			return nil, fmt.Errorf("decode persisted DNS RPC resolver config: %w", err)
		}
		if len(path) > 0 {
			if err := json.Unmarshal(path, &request.ResolverIPsecPath); err != nil {
				return nil, ErrGatewayDNSRPCMalformed
			}
		}
		if !validGatewayDNSResolverConfig(request) {
			return nil, ErrGatewayDNSRPCMalformed
		}
		out = append(out, request)
	}
	return out, rows.Err()
}

// Complete is called only after the agent-control handler authenticated the
// client certificate and supplies that authenticated org/gateway pair. It locks
// the durable row, validates the full echoed response, and permits one terminal
// completion. A second completion/replay is refused.
func (m *PostgresGatewayDNSMailbox) Complete(ctx context.Context, authenticatedOrg, authenticatedGateway uuid.UUID, response GatewayDNSResponse) error {
	if m == nil || m.pool == nil || authenticatedOrg == uuid.Nil || authenticatedGateway == uuid.Nil || response.RequestID == uuid.Nil {
		return ErrGatewayDNSRPCMalformed
	}
	return retryMailboxCompletion(ctx, func() error {
		return m.completeAttempt(ctx, authenticatedOrg, authenticatedGateway, response)
	})
}

// Retry only an unambiguous server serialization refusal, after the previous
// transaction has rolled back. Each attempt rereads and revalidates everything;
// no response, request deadline, or authorization is reused from a failed tx.
func retryMailboxCompletion(ctx context.Context, attempt func() error) error {
	for n := 0; n < 3; n++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		err := attempt()
		if err == nil {
			return nil
		}
		if contextErr := ctx.Err(); contextErr != nil {
			return contextErr
		}
		if !mailboxSerializationFailure(err) || n == 2 {
			return err
		}
	}
	panic("unreachable mailbox retry")
}
func mailboxSerializationFailure(err error) bool {
	// A single wrapping chain is allowed; joined/ambiguous errors never retry.
	for err != nil {
		if pg, ok := err.(*pgconn.PgError); ok {
			return pg.Code == "40001"
		}
		wrapped, ok := err.(interface{ Unwrap() error })
		if !ok {
			return false
		}
		err = wrapped.Unwrap()
	}
	return false
}
func (m *PostgresGatewayDNSMailbox) completeAttempt(ctx context.Context, authenticatedOrg, authenticatedGateway uuid.UUID, response GatewayDNSResponse) (result error) {
	tx, err := m.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
	if err != nil {
		return err
	}
	defer func() {
		// Rollback completes before the outer loop can acquire a new transaction.
		// Unknown cleanup failure prevents retry; pgx closes a failed rollback conn.
		rollbackErr := tx.Rollback(ctx)
		if mailboxSerializationFailure(result) && rollbackErr != nil && !errors.Is(rollbackErr, pgx.ErrTxClosed) {
			result = errors.Join(result, rollbackErr)
		}
	}()
	// Take the same organization lock before even the request row: completion
	// must not invert the lifecycle's organization -> resource -> config order.
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1::text, 0))`, authenticatedOrg); err != nil {
		return err
	}
	var request GatewayDNSRequest
	var types, endpoints, path []byte
	err = tx.QueryRow(ctx, `
SELECT request_id,protocol_version,org_id,resource_id,site_id,gateway_id,resolver_config_id,resolver_config_version,resolver_profile_id,COALESCE(resolver_match_suffix,''),resolver_endpoints,hostname,record_types,deadline,resolver_ipsec_path,resolver_kind,COALESCE(application_desired_revision,0)
FROM fqdn_gateway_dns_requests WHERE request_id=$1 FOR UPDATE`, response.RequestID).
		Scan(&request.RequestID, &request.Version, &request.OrgID, &request.ResourceID, &request.SiteID, &request.GatewayID, &request.ResolverConfigID, &request.ResolverConfigVersion, &request.ResolverProfileID, &request.ResolverMatchSuffix, &endpoints, &request.Hostname, &types, &request.Deadline, &path, &request.ResolverKind, &request.ApplicationDesiredRevision)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrGatewayDNSRPCReplay
	}
	if err != nil {
		return err
	}
	if err := json.Unmarshal(types, &request.RecordTypes); err != nil {
		return err
	}
	if err := json.Unmarshal(endpoints, &request.ResolverEndpoints); err != nil || !validGatewayDNSResolverConfig(request) {
		return ErrGatewayDNSRPCMalformed
	}
	if len(path) > 0 {
		if err := json.Unmarshal(path, &request.ResolverIPsecPath); err != nil {
			return ErrGatewayDNSRPCMalformed
		}
	}
	if request.OrgID != authenticatedOrg || request.GatewayID != authenticatedGateway {
		return ErrGatewayDNSRPCIdentity
	}
	if err := validateCurrentMailboxContext(ctx, tx, request); err != nil {
		if errors.Is(err, ErrSuperseded) {
			if _, updateErr := tx.Exec(ctx, `UPDATE fqdn_gateway_dns_requests SET state='expired',expired_at=now() WHERE request_id=$1 AND state='pending'`, request.RequestID); updateErr != nil {
				return updateErr
			}
			if commitErr := tx.Commit(ctx); commitErr != nil {
				return commitErr
			}
		}
		return err
	}
	if m.now().After(request.Deadline) {
		if _, err := tx.Exec(ctx, `UPDATE fqdn_gateway_dns_requests SET state='expired',expired_at=now() WHERE request_id=$1 AND state='pending'`, request.RequestID); err != nil {
			return err
		}
		if err := tx.Commit(ctx); err != nil {
			return err
		}
		return ErrGatewayDNSRPCStale
	}
	if _, validationErr := validateGatewayDNSResponse(request, response, m.now(), m.maxAge); validationErr != nil && !isTerminalTransportResponse(response, validationErr) {
		return validationErr
	}
	body, err := json.Marshal(response)
	if err != nil {
		return err
	}
	command, err := tx.Exec(ctx, `UPDATE fqdn_gateway_dns_requests SET state='completed',response=$2,completed_at=now() WHERE request_id=$1 AND state='pending'`, request.RequestID, body)
	if err != nil {
		return err
	}
	if command.RowsAffected() != 1 {
		return ErrGatewayDNSRPCReplay
	}
	return tx.Commit(ctx)
}

// validateCurrentMailboxContext is the tenant/context integrity boundary. The
// scheduler derives requests from storage, but a stale replica or programming
// mistake must still never bind a resource in one org to a Site/Gateway from
// another or to a gateway that was reselected/moved after enqueue. Locking the
// resource row serializes this check with resolver-context edits.
func validateCurrentMailboxContext(ctx context.Context, tx pgx.Tx, request GatewayDNSRequest) error {
	if !validGatewayDNSResolverConfig(request) {
		return ErrSuperseded
	}
	var resourceOrg, selectedSite, selectedGateway, siteOrg, gatewayOrg, gatewaySite uuid.UUID
	var rpcVersion int
	var ipsecRPCVersion int
	var staticReady bool
	var currentHostname string
	var currentDesired int64
	err := tx.QueryRow(ctx, `
SELECT r.org_id,r.resolver_site_id,r.resolver_node_id,s.org_id,n.org_id,n.site_id,
       CASE
         WHEN jsonb_typeof(n.capabilities->'dns_resolve_rpc_version') = 'number'
           AND (n.capabilities->>'dns_resolve_rpc_version') ~ '^[0-9]+$'
         THEN (n.capabilities->>'dns_resolve_rpc_version')::integer
         ELSE 0
       END,
       CASE WHEN n.capabilities->'dns_ipsec_resolve_version'='1'::jsonb THEN 1 ELSE 0 END, fqdn_application_ipsec_path_valid(r.org_id,r.resolver_site_id,r.resolver_node_id,r.application_ipsec_connection_id,r.application_ipsec_configuration_revision),r.fqdn,COALESCE((SELECT desired_revision FROM ipsec_connections WHERE id=r.application_ipsec_connection_id),0)
FROM fqdn_resources r
JOIN sites s ON s.id=r.resolver_site_id
JOIN nodes n ON n.id=$2
WHERE r.id=$1 FOR UPDATE OF r,s,n`, request.ResourceID, request.GatewayID).
		Scan(&resourceOrg, &selectedSite, &selectedGateway, &siteOrg, &gatewayOrg, &gatewaySite, &rpcVersion, &ipsecRPCVersion, &staticReady, &currentHostname, &currentDesired)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrSuperseded
	}
	if err != nil {
		return err
	}
	if resourceOrg != request.OrgID || siteOrg != request.OrgID || gatewayOrg != request.OrgID || selectedSite != request.SiteID || gatewaySite != request.SiteID {
		return ErrSuperseded
	}
	if selectedGateway != request.GatewayID {
		// D17: another gateway may carry the request only as a live failover for an offline selected
		// gateway; IPsec-resolved and application-path requests never fail over.
		if request.ResolverIPsecPath != nil || request.ResolverKind != "" {
			return ErrSuperseded
		}
		var authorized bool
		if err := tx.QueryRow(ctx, `SELECT `+resolverGatewayAuthorizedSQL("r", "$2::uuid")+` FROM fqdn_resources r WHERE r.id=$1`, request.ResourceID, request.GatewayID).Scan(&authorized); err != nil {
			return err
		}
		if !authorized {
			return ErrSuperseded
		}
	}
	if request.Hostname != currentHostname || (request.ResolverKind == "static_cname" && (!staticReady || request.ApplicationDesiredRevision <= 0 || request.ApplicationDesiredRevision != currentDesired)) {
		return ErrSuperseded
	}
	if rpcVersion < int(GatewayDNSRPCVersion) || (request.ResolverIPsecPath != nil && ipsecRPCVersion != 1) {
		return ErrGatewayDNSRPCVersion
	}
	var configID uuid.UUID
	var configVersion int64
	err = tx.QueryRow(ctx, `
SELECT id,version
FROM fqdn_resolver_context_configs
WHERE org_id=$1 AND site_id=$2 AND gateway_id=$3 AND state='active'
FOR UPDATE`, request.OrgID, request.SiteID, request.GatewayID).Scan(&configID, &configVersion)
	if errors.Is(err, pgx.ErrNoRows) || configID != request.ResolverConfigID || configVersion != request.ResolverConfigVersion {
		return ErrSuperseded
	}
	if err != nil {
		return err
	}
	var legacyDefault bool
	var currentPath []byte
	var pathAvailable bool
	var staticJSON []byte
	err = tx.QueryRow(ctx, `SELECT legacy_default,CASE WHEN ipsec_connection_id IS NULL THEN NULL ELSE jsonb_build_object('connection_id',ipsec_connection_id,'configuration_revision',ipsec_configuration_revision,'source_address',host(ipsec_source_address)) END,
 (ipsec_connection_id IS NULL OR fqdn_ipsec_resolver_profile_valid(id,org_id)),static_records FROM fqdn_resolver_context_profiles WHERE id=$1 AND config_id=$2 AND org_id=$3`, request.ResolverProfileID, configID, request.OrgID).Scan(&legacyDefault, &currentPath, &pathAvailable, &staticJSON)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrSuperseded
	}
	if err != nil {
		return err
	}
	var selectedPath *ResolverIPsecPath
	if len(currentPath) > 0 {
		if err := json.Unmarshal(currentPath, &selectedPath); err != nil {
			return ErrSuperseded
		}
	}
	if !pathAvailable || !sameIPsecPath(selectedPath, request.ResolverIPsecPath) {
		return ErrSuperseded
	}
	if request.ResolverKind == "static_cname" {
		var records []StaticRecord
		if json.Unmarshal(staticJSON, &records) != nil || !validStaticRecords(records) {
			return ErrSuperseded
		}
		found := false
		for _, r := range records {
			if r.Name == request.Hostname && r.Type == "CNAME" {
				found = true
			}
		}
		if !found || selectedPath != nil {
			return ErrSuperseded
		}
	} else if string(staticJSON) != "[]" && string(staticJSON) != "null" && len(staticJSON) > 0 {
		return ErrSuperseded
	}
	if legacyDefault {
		if request.ResolverMatchSuffix != "" {
			return ErrSuperseded
		}
	} else {
		var suffixExists bool
		err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM fqdn_resolver_context_profile_suffixes WHERE profile_id=$1 AND org_id=$2 AND suffix=$3 AND (lower($4)=suffix OR lower($4) LIKE '%.'||suffix))`, request.ResolverProfileID, request.OrgID, request.ResolverMatchSuffix, request.Hostname).Scan(&suffixExists)
		if err != nil || !suffixExists {
			return ErrSuperseded
		}
		var moreSpecific bool
		err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM fqdn_resolver_context_profiles p JOIN fqdn_resolver_context_profile_suffixes s ON s.profile_id=p.id AND s.org_id=p.org_id WHERE p.config_id=$1 AND p.org_id=$2 AND length(s.suffix)>length($3) AND (lower($4)=s.suffix OR lower($4) LIKE '%.'||s.suffix))`, configID, request.OrgID, request.ResolverMatchSuffix, request.Hostname).Scan(&moreSpecific)
		if err != nil || moreSpecific {
			return ErrSuperseded
		}
	}
	rows, err := tx.Query(ctx, `
SELECT host(address),port,transport
FROM fqdn_resolver_context_profile_endpoints
WHERE profile_id=$1 AND org_id=$2
ORDER BY ordinal`, request.ResolverProfileID, request.OrgID)
	if err != nil {
		return err
	}
	defer rows.Close()
	endpoints := make([]ResolverEndpoint, 0, len(request.ResolverEndpoints))
	for rows.Next() {
		var raw string
		var endpoint ResolverEndpoint
		if err := rows.Scan(&raw, &endpoint.Port, &endpoint.Transport); err != nil {
			return err
		}
		address, err := netip.ParseAddr(raw)
		if err != nil {
			return ErrSuperseded
		}
		endpoint.Address = address
		endpoints = append(endpoints, endpoint)
	}
	if err := rows.Err(); err != nil || !sameResolverEndpoints(request.ResolverEndpoints, endpoints) {
		return ErrSuperseded
	}
	return nil
}

func sameResolverEndpoints(a, b []ResolverEndpoint) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Address != b[i].Address || a[i].Port != b[i].Port || a[i].Transport != b[i].Transport {
			return false
		}
	}
	return true
}

// isTerminalTransportResponse permits only the declared transport failures to
// be durably completed. Their identity/freshness was validated before the
// error was returned, so the scheduler can observe a compatibility refusal or
// disconnect immediately rather than waiting until the request deadline.
func isTerminalTransportResponse(response GatewayDNSResponse, err error) bool {
	switch response.ErrorCode {
	case GatewayDNSRPCUnsupportedVersion:
		return errors.Is(err, ErrGatewayDNSRPCVersion)
	case GatewayDNSRPCDeadlineExceeded:
		return errors.Is(err, ErrTimeout)
	case GatewayDNSRPCDisconnected, GatewayDNSRPCUnavailable:
		return errors.Is(err, ErrGatewayDNSRPCUnavailable)
	default:
		return false
	}
}

func (m *PostgresGatewayDNSMailbox) Await(ctx context.Context, requestID uuid.UUID) (GatewayDNSResponse, error) {
	if m == nil || m.pool == nil || requestID == uuid.Nil {
		return GatewayDNSResponse{}, ErrGatewayDNSRPCUnavailable
	}
	ticker := time.NewTicker(m.poll)
	defer ticker.Stop()
	for {
		response, state, err := m.read(ctx, requestID)
		if err != nil {
			return GatewayDNSResponse{}, err
		}
		switch state {
		case "completed":
			return response, nil
		case "expired":
			return GatewayDNSResponse{}, ErrTimeout
		}
		select {
		case <-ctx.Done():
			return GatewayDNSResponse{}, ctx.Err()
		case <-ticker.C:
		}
	}
}

func (m *PostgresGatewayDNSMailbox) Expire(ctx context.Context, requestID uuid.UUID, at time.Time) error {
	if m == nil || m.pool == nil || requestID == uuid.Nil {
		return nil
	}
	_, err := m.pool.Exec(ctx, `UPDATE fqdn_gateway_dns_requests SET state='expired',expired_at=$2 WHERE request_id=$1 AND state='pending'`, requestID, at)
	return err
}

func (m *PostgresGatewayDNSMailbox) read(ctx context.Context, requestID uuid.UUID) (GatewayDNSResponse, string, error) {
	var state string
	var raw []byte
	err := m.pool.QueryRow(ctx, `SELECT state,COALESCE(response,'{}'::jsonb) FROM fqdn_gateway_dns_requests WHERE request_id=$1`, requestID).Scan(&state, &raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return GatewayDNSResponse{}, "", ErrGatewayDNSRPCReplay
	}
	if err != nil {
		return GatewayDNSResponse{}, "", err
	}
	if state != "completed" {
		return GatewayDNSResponse{}, state, nil
	}
	var response GatewayDNSResponse
	if err := json.Unmarshal(raw, &response); err != nil {
		return GatewayDNSResponse{}, "", err
	}
	return response, state, nil
}
