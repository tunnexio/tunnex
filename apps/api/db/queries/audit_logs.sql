-- audit_logs is append-only for ordinary callers. The only deletion seam is the
-- bounded security-definer retention function introduced in migration 0129.

-- name: InsertAuditLog :one
INSERT INTO audit_logs (org_id, actor_user_id, action, target_type, target_id, metadata)
VALUES ($1, $2, $3, $4, $5, $6)
RETURNING *;

-- name: InsertSystemAuditLog :one
-- Append a system/service-initiated audit row: actor_user_id is NULL and the actor is NAMED in
-- actor_system (e.g. 'idp-sync'). The metadata carries the CAUSE. Used when no human initiated
-- the action (S7.5.2 idp-sync deprovisioning).
INSERT INTO audit_logs (org_id, actor_system, action, target_type, target_id, metadata)
VALUES ($1, $2, $3, $4, $5, $6)
RETURNING *;

-- name: ListAuditLogsByOrg :many
-- Org-scoped audit feed with optional filters (actor / action / date range) and
-- KEYSET pagination on (created_at, id) DESC. Every filter + cursor param is
-- nullable, so the S4.3 dashboard passes none (latest N). The cursor is written
-- as a ROW-VALUE comparison so it plans against (org_id, created_at DESC, id DESC)
-- rather than an OR-expansion the planner can't use.
SELECT * FROM audit_logs
WHERE org_id = $1
  AND (sqlc.narg('actor')::uuid IS NULL OR actor_user_id = sqlc.narg('actor'))
  AND (sqlc.narg('action')::text IS NULL OR action = sqlc.narg('action'))
  AND (sqlc.narg('action_prefix')::text IS NULL OR starts_with(action, sqlc.narg('action_prefix')))
  AND (sqlc.narg('target_type')::text IS NULL OR target_type = sqlc.narg('target_type'))
  AND (sqlc.narg('target_id')::text IS NULL OR target_id = sqlc.narg('target_id'))
  AND (sqlc.narg('from_ts')::timestamptz IS NULL OR created_at >= sqlc.narg('from_ts'))
  AND (sqlc.narg('to_ts')::timestamptz IS NULL OR created_at <= sqlc.narg('to_ts'))
  AND (sqlc.narg('cursor_ts')::timestamptz IS NULL OR (created_at, id) < (sqlc.narg('cursor_ts'), sqlc.narg('cursor_id')::uuid))
ORDER BY created_at DESC, id DESC
LIMIT sqlc.arg('lim');

-- name: ListDeploymentAuditLogs :many
-- lint:cross-org — the deployment feed (OBS-SEC-1 D2): rows that belong to no organization
-- (deployment administrator grants, control plane upgrades, server settings, the gateway control
-- address) and rows whose organization could not be resolved. The handler admits deployment
-- administrators only. Same filters, order and keyset as ListAuditLogsByOrg.
SELECT * FROM audit_logs
WHERE org_id IS NULL
  AND (sqlc.narg('actor')::uuid IS NULL OR actor_user_id = sqlc.narg('actor'))
  AND (sqlc.narg('action')::text IS NULL OR action = sqlc.narg('action'))
  AND (sqlc.narg('action_prefix')::text IS NULL OR starts_with(action, sqlc.narg('action_prefix')))
  AND (sqlc.narg('target_type')::text IS NULL OR target_type = sqlc.narg('target_type'))
  AND (sqlc.narg('target_id')::text IS NULL OR target_id = sqlc.narg('target_id'))
  AND (sqlc.narg('from_ts')::timestamptz IS NULL OR created_at >= sqlc.narg('from_ts'))
  AND (sqlc.narg('to_ts')::timestamptz IS NULL OR created_at <= sqlc.narg('to_ts'))
  AND (sqlc.narg('cursor_ts')::timestamptz IS NULL OR (created_at, id) < (sqlc.narg('cursor_ts'), sqlc.narg('cursor_id')::uuid))
ORDER BY created_at DESC, id DESC
LIMIT sqlc.arg('lim');

-- name: InsertAccountAuditLog :execrows
-- lint:cross-org — an account event (sign-in, sign-out, password change) belongs to the account,
-- not to one organization (OBS-SEC-1 D3). One row per organization the account is an active member
-- of, so each organization's administrators see their own people; one row with no organization
-- when the account has no membership. A single statement, so the rows land together or not at all.
INSERT INTO audit_logs (org_id, actor_user_id, actor_system, action, target_type, target_id, metadata)
SELECT scope.org_id, sqlc.narg('actor_user_id')::uuid, sqlc.narg('actor_system')::text,
       sqlc.arg('action')::text, 'user', sqlc.arg('user_id')::uuid::text, sqlc.arg('metadata')::jsonb
FROM (
    SELECT m.org_id FROM memberships m
    WHERE m.user_id = sqlc.arg('user_id')::uuid AND m.access_revoked_at IS NULL
    UNION ALL
    SELECT NULL::uuid
    WHERE NOT EXISTS (
        SELECT 1 FROM memberships m
        WHERE m.user_id = sqlc.arg('user_id')::uuid AND m.access_revoked_at IS NULL
    )
) AS scope;

-- name: LockLiveAuditLogRetentionOrganization :one
-- Settings are user-facing configuration and may only change for a live tenant.
SELECT id FROM organizations
WHERE id=sqlc.arg(org_id) AND deleted_at IS NULL
FOR UPDATE;

-- name: LockAuditLogRetentionOrganization :one
-- lint:allow-deleted — a persisted bounded policy keeps draining evidence for
-- a soft-deleted tenant. The row lock serializes scheduled/manual claims.
SELECT id FROM organizations
WHERE id=sqlc.arg(org_id)
FOR UPDATE;

-- name: GetAuditLogRetentionSettings :one
SELECT * FROM audit_log_retention_settings
WHERE org_id=sqlc.arg(org_id);

-- name: GetAuditLogRetentionSettingsForUpdate :one
SELECT * FROM audit_log_retention_settings
WHERE org_id=sqlc.arg(org_id)
FOR UPDATE;

-- name: InsertAuditLogRetentionSettings :one
INSERT INTO audit_log_retention_settings (
    org_id,retention_days,cleanup_interval_minutes,revision,updated_by_user_id
) VALUES (
    sqlc.arg(org_id),sqlc.narg(retention_days),sqlc.arg(cleanup_interval_minutes),1,
    sqlc.arg(updated_by_user_id)
)
RETURNING *;

-- name: UpdateAuditLogRetentionSettings :one
UPDATE audit_log_retention_settings
SET retention_days=sqlc.narg(retention_days),
    cleanup_interval_minutes=sqlc.arg(cleanup_interval_minutes),
    revision=sqlc.arg(revision),
    updated_by_user_id=sqlc.arg(updated_by_user_id)
WHERE org_id=sqlc.arg(org_id)
RETURNING *;

-- name: ListDueAuditLogRetentionOrganizations :many
-- lint:cross-org — new claims require an explicitly persisted bounded policy
-- and eligible evidence. Expired claims are still enumerated for recovery even
-- after the final eligible row is gone or the policy returns to Forever.
SELECT setting.org_id
FROM audit_log_retention_settings setting
WHERE NOT EXISTS (
      SELECT 1 FROM audit_log_retention_runs active
      WHERE active.org_id=setting.org_id
        AND active.status='running'
        AND active.lease_expires_at > statement_timestamp()
  )
  AND (
      -- Expired claims must be reclaimed even after their final batch removed
      -- the last eligible row or the policy switched back to Forever.
      EXISTS (
          SELECT 1 FROM audit_log_retention_runs expired
          WHERE expired.org_id=setting.org_id
            AND expired.status='running'
            AND expired.lease_expires_at <= statement_timestamp()
      )
      OR (
          setting.retention_days IS NOT NULL
          AND EXISTS (
              SELECT 1
              FROM audit_logs audit
              WHERE audit.org_id=setting.org_id
      AND NOT COALESCE((audit.target_type='app_access' AND audit.action IN ('app_access.grant_created','app_access.grant_updated','app_access.grant_revoked','app_access.grant_subject_removed','app_access.grant_retention_context')),false)
                AND audit.created_at
                    < statement_timestamp()
                        - setting.retention_days * interval '24 hours'
                AND NOT EXISTS (
                    SELECT 1 FROM k8s_connector_handoff_operations operation
                    WHERE operation.cas_audit_id=audit.id
                      AND operation.org_id=audit.org_id
                )
          )
          AND COALESCE((
              SELECT (latest.status='succeeded' AND latest.more_pending)
                 OR latest.completed_at
                    + setting.cleanup_interval_minutes * interval '1 minute'
                    <= statement_timestamp()
              FROM audit_log_retention_runs latest
              WHERE latest.org_id=setting.org_id AND latest.status <> 'running'
              ORDER BY latest.started_at DESC,latest.id DESC
              LIMIT 1
          ),true)
      )
  )
ORDER BY (
    SELECT latest.completed_at
    FROM audit_log_retention_runs latest
    WHERE latest.org_id=setting.org_id AND latest.status <> 'running'
    ORDER BY latest.started_at DESC,latest.id DESC
    LIMIT 1
) NULLS FIRST,setting.org_id
LIMIT sqlc.arg(org_limit);

-- name: IsAuditLogRetentionDue :one
SELECT EXISTS (
    SELECT 1
    FROM audit_log_retention_settings setting
    JOIN audit_logs audit ON audit.org_id=setting.org_id
    WHERE setting.org_id=sqlc.arg(org_id)
      AND setting.retention_days IS NOT NULL
      AND audit.created_at
          < statement_timestamp()
              - setting.retention_days * interval '24 hours'
      AND NOT EXISTS (
          SELECT 1 FROM k8s_connector_handoff_operations operation
          WHERE operation.cas_audit_id=audit.id
            AND operation.org_id=audit.org_id
      )
)
AND NOT EXISTS (
    SELECT 1 FROM audit_log_retention_runs active
    WHERE active.org_id=sqlc.arg(org_id)
      AND active.status='running'
      AND active.lease_expires_at > statement_timestamp()
)
AND COALESCE((
    SELECT (latest.status='succeeded' AND latest.more_pending)
       OR latest.completed_at
          + sqlc.arg(cleanup_interval_minutes)::integer * interval '1 minute'
          <= statement_timestamp()
    FROM audit_log_retention_runs latest
    WHERE latest.org_id=sqlc.arg(org_id) AND latest.status <> 'running'
    ORDER BY latest.started_at DESC,latest.id DESC
    LIMIT 1
),true) AS due;

-- name: ExpireAuditLogRetentionRun :one
UPDATE audit_log_retention_runs
SET status='failed',completed_at=GREATEST(clock_timestamp(),started_at),lease_expires_at=NULL,
    more_pending=true,error_code='lease_expired'
WHERE org_id=sqlc.arg(org_id)
  AND status='running'
  AND lease_expires_at <= clock_timestamp()
RETURNING *;

-- name: InsertScheduledAuditLogRetentionRun :one
INSERT INTO audit_log_retention_runs (
    org_id,trigger_kind,status,retention_days,cleanup_interval_minutes,
    settings_revision,batch_size,max_batches,cutoff_at,started_at,
    lease_expires_at
) VALUES (
    sqlc.arg(org_id),'scheduled','running',sqlc.arg(retention_days),
    sqlc.arg(cleanup_interval_minutes),sqlc.arg(settings_revision),
    sqlc.arg(batch_size),sqlc.arg(max_batches),
    statement_timestamp() - sqlc.arg(retention_days)::integer * interval '24 hours',
    statement_timestamp(),statement_timestamp() + interval '15 minutes'
)
RETURNING *;

-- name: InsertManualAuditLogRetentionRun :one
INSERT INTO audit_log_retention_runs (
    org_id,trigger_kind,status,manual_idempotency_key,requested_by_user_id,
    retention_days,cleanup_interval_minutes,settings_revision,batch_size,
    max_batches,cutoff_at,started_at,lease_expires_at
) VALUES (
    sqlc.arg(org_id),'manual','running',sqlc.arg(manual_idempotency_key),
    sqlc.arg(requested_by_user_id),sqlc.arg(retention_days),
    sqlc.arg(cleanup_interval_minutes),sqlc.arg(settings_revision),
    sqlc.arg(batch_size),sqlc.arg(max_batches),
    statement_timestamp() - sqlc.arg(retention_days)::integer * interval '24 hours',
    statement_timestamp(),statement_timestamp() + interval '15 minutes'
)
RETURNING *;

-- name: GetManualAuditLogRetentionRun :one
SELECT * FROM audit_log_retention_runs
WHERE org_id=sqlc.arg(org_id)
  AND manual_idempotency_key=sqlc.arg(manual_idempotency_key);

-- name: PruneAuditLogRetentionRunHistory :execrows
-- Bound automatic scheduler history without weakening manual idempotency:
-- manual runs and running claims are never candidates.
WITH obsolete AS (
    SELECT run.id
    FROM audit_log_retention_runs run
    WHERE run.org_id=sqlc.arg(org_id)
      AND run.trigger_kind='scheduled'
      AND run.status <> 'running'
    ORDER BY run.started_at DESC,run.id DESC
    LIMIT sqlc.arg(delete_limit)::integer
    OFFSET sqlc.arg(keep_terminal)::integer
    FOR UPDATE SKIP LOCKED
)
DELETE FROM audit_log_retention_runs target
USING obsolete
WHERE target.org_id=sqlc.arg(org_id) AND target.id=obsolete.id;

-- name: GetRunningAuditLogRetentionRun :one
SELECT * FROM audit_log_retention_runs
WHERE org_id=sqlc.arg(org_id) AND status='running'
LIMIT 1;

-- name: GetLatestAuditLogRetentionRun :one
SELECT * FROM audit_log_retention_runs
WHERE org_id=sqlc.arg(org_id)
ORDER BY started_at DESC,id DESC
LIMIT 1;

-- name: RenewAuditLogRetentionRunLease :execrows
UPDATE audit_log_retention_runs
SET lease_expires_at=clock_timestamp() + interval '15 minutes'
WHERE id=sqlc.arg(id) AND org_id=sqlc.arg(org_id) AND status='running'
  AND lease_expires_at > clock_timestamp();

-- name: FinalizeAuditLogRetentionRunSuccess :one
UPDATE audit_log_retention_runs
SET status='succeeded',completed_at=GREATEST(clock_timestamp(),started_at),lease_expires_at=NULL,
    more_pending=sqlc.arg(more_pending),error_code=NULL
WHERE id=sqlc.arg(id) AND org_id=sqlc.arg(org_id) AND status='running'
  AND lease_expires_at > clock_timestamp()
RETURNING *;

-- name: FinalizeAuditLogRetentionRunFailure :one
UPDATE audit_log_retention_runs
SET status='failed',completed_at=GREATEST(clock_timestamp(),started_at),lease_expires_at=NULL,
    more_pending=true,error_code=sqlc.arg(error_code)
WHERE id=sqlc.arg(id) AND org_id=sqlc.arg(org_id) AND status='running'
  AND lease_expires_at > clock_timestamp()
RETURNING *;

-- name: PruneAuditLogsByAgeBatch :one
-- This security-definer function is the only authorized DELETE path. Its SQL
-- body locks the exact unexpired durable run and derives tenant/cutoff from it.
SELECT audit_log_retention_prune_batch(
    sqlc.arg(run_id)
);

-- name: AuditLogRetentionMorePending :one
SELECT EXISTS (
    SELECT 1 FROM audit_logs audit
    WHERE audit.org_id=sqlc.arg(org_id)
      AND NOT COALESCE((audit.target_type='app_access' AND audit.action IN ('app_access.grant_created','app_access.grant_updated','app_access.grant_revoked','app_access.grant_subject_removed','app_access.grant_retention_context')),false)
      AND audit.created_at < sqlc.arg(older_than)
      AND NOT EXISTS (
          SELECT 1 FROM k8s_connector_handoff_operations operation
          WHERE operation.cas_audit_id=audit.id
            AND operation.org_id=audit.org_id
      )
) AS more_pending;

-- name: ResolveAuditTargetNames :many
-- OBS-UX-1 D6: today's names of the targets on one audit page, one organization. Kinds and ids are
-- parallel arrays. A kind this query does not know, or a target that no longer exists, returns no row.
-- Personal Vault credentials and Local Sharing shares are left out on purpose.
-- lint:allow-deleted — the audit log is history: a removed device, person or organization stays named
-- in the events that acted on it.
WITH wanted AS (
  SELECT unnest(sqlc.arg(kinds)::text[]) AS kind, unnest(sqlc.arg(ids)::uuid[]) AS id
)
SELECT w.kind::text AS kind, w.id::uuid AS id, d.name::text AS name FROM wanted w JOIN devices d ON d.id = w.id AND d.org_id = sqlc.arg(org_id)::uuid WHERE w.kind IN ('device', 'agent')
UNION ALL
SELECT w.kind::text AS kind, w.id::uuid AS id, n.name::text FROM wanted w JOIN nodes n ON n.id = w.id AND n.org_id = sqlc.arg(org_id)::uuid WHERE w.kind = 'node'
UNION ALL
SELECT w.kind::text AS kind, w.id::uuid AS id, COALESCE(NULLIF(r.label, ''), r.name)::text FROM wanted w JOIN resources r ON r.id = w.id AND r.org_id = sqlc.arg(org_id)::uuid WHERE w.kind = 'resource'
UNION ALL
SELECT w.kind::text AS kind, w.id::uuid AS id, COALESCE(NULLIF(f.label, ''), f.name)::text FROM wanted w JOIN fqdn_resources f ON f.id = w.id AND f.org_id = sqlc.arg(org_id)::uuid WHERE w.kind = 'fqdn_resource'
UNION ALL
SELECT w.kind::text AS kind, w.id::uuid AS id, g.name::text FROM wanted w JOIN user_groups g ON g.id = w.id AND g.org_id = sqlc.arg(org_id)::uuid WHERE w.kind IN ('group', 'user_group')
UNION ALL
SELECT w.kind::text AS kind, w.id::uuid AS id, g.name::text FROM wanted w JOIN agent_groups g ON g.id = w.id AND g.org_id = sqlc.arg(org_id)::uuid WHERE w.kind = 'agent_group'
UNION ALL
SELECT w.kind::text AS kind, w.id::uuid AS id, s.name::text FROM wanted w JOIN sites s ON s.id = w.id AND s.org_id = sqlc.arg(org_id)::uuid WHERE w.kind = 'site'
UNION ALL
SELECT w.kind::text AS kind, w.id::uuid AS id, c.name::text FROM wanted w JOIN k8s_clusters c ON c.id = w.id AND c.org_id = sqlc.arg(org_id)::uuid WHERE w.kind = 'k8s_cluster'
UNION ALL
SELECT w.kind::text AS kind, w.id::uuid AS id, p.name::text FROM wanted w JOIN agent_mcp_profiles p ON p.id = w.id AND p.org_id = sqlc.arg(org_id)::uuid WHERE w.kind = 'agent_mcp_profile'
UNION ALL
SELECT w.kind::text AS kind, w.id::uuid AS id, k.name::text FROM wanted w JOIN ai_workload_static_keys k ON k.id = w.id AND k.org_id = sqlc.arg(org_id)::uuid WHERE w.kind = 'ai_workload_static_key'
UNION ALL
-- WL-UX-1 D6: workload and enrollment-key events name their target.
SELECT w.kind::text AS kind, w.id::uuid AS id, a.name::text FROM wanted w JOIN ai_workloads a ON a.id = w.id AND a.org_id = sqlc.arg(org_id)::uuid WHERE w.kind = 'ai_workload'
UNION ALL
SELECT w.kind::text AS kind, w.id::uuid AS id, k.name::text FROM wanted w JOIN ai_workload_enrollment_keys k ON k.id = w.id AND k.org_id = sqlc.arg(org_id)::uuid WHERE w.kind = 'ai_workload_enrollment_key'
UNION ALL
-- A membership event's target is the person's id, like a person event's.
SELECT w.kind::text AS kind, w.id::uuid AS id, COALESCE(NULLIF(u.name, ''), u.email)::text FROM wanted w JOIN users u ON u.id = w.id WHERE w.kind IN ('user', 'membership')
  AND EXISTS (SELECT 1 FROM memberships m WHERE m.user_id = u.id AND m.org_id = sqlc.arg(org_id)::uuid)
UNION ALL
SELECT w.kind::text AS kind, w.id::uuid AS id, o.name::text FROM wanted w JOIN organizations o ON o.id = w.id AND o.id = sqlc.arg(org_id)::uuid WHERE w.kind IN ('organization', 'org')
UNION ALL
-- SMOKE-FIX-1 F5: an access rule reads as "source → destination", as the Access page shows it.
SELECT w.kind::text AS kind, w.id::uuid AS id, (
    COALESCE(sg.name, sag.name, NULLIF(su.name, ''), su.email, sd.name, ss.name, p.src_cidr, 'Any source')
    || ' → ' ||
    COALESCE(NULLIF(dr.label, ''), dr.name, NULLIF(df.label, ''), df.name, dg.name, ds.name, dks.name, dkc.name,
             'Kubernetes API of ' || dac.name, 'a removed destination')
)::text
FROM wanted w
JOIN policy_rules p ON p.id = w.id AND p.org_id = sqlc.arg(org_id)::uuid
LEFT JOIN user_groups sg ON sg.id = p.src_group_id
LEFT JOIN agent_groups sag ON sag.id = p.src_agent_group_id
LEFT JOIN users su ON su.id = p.src_user_id
LEFT JOIN devices sd ON sd.id = p.src_device_id
LEFT JOIN sites ss ON ss.id = p.src_site_id
LEFT JOIN resources dr ON dr.id = p.dst_resource_id
LEFT JOIN fqdn_resources df ON df.id = p.dst_fqdn_resource_id
LEFT JOIN user_groups dg ON dg.id = p.dst_group_id
LEFT JOIN sites ds ON ds.id = p.dst_site_id
LEFT JOIN k8s_services dks ON dks.id = p.dst_k8s_service_id
LEFT JOIN k8s_clusters dkc ON dkc.id = p.dst_k8s_cluster_id
LEFT JOIN k8s_api_endpoints dae ON dae.id = p.dst_k8s_api_endpoint_id
LEFT JOIN k8s_clusters dac ON dac.id = dae.cluster_id
WHERE w.kind = 'policy_rule'
UNION ALL
-- A network range reads as its CIDR and the site it belongs to.
SELECT w.kind::text AS kind, w.id::uuid AS id, (sub.cidr::text || ' · ' || s.name)::text
FROM wanted w JOIN site_subnets sub ON sub.id = w.id JOIN sites s ON s.id = sub.site_id AND s.org_id = sqlc.arg(org_id)::uuid
WHERE w.kind = 'site_subnet'
UNION ALL
-- 'ai_policy' rows point at a provider connection, a model grant, a team, a device, a user group or the
-- organization itself (cost settings); each is named from its own table, all in this organization.
SELECT w.kind::text AS kind, w.id::uuid AS id, c.name::text FROM wanted w JOIN ai_provider_connections c ON c.id = w.id AND c.org_id = sqlc.arg(org_id)::uuid WHERE w.kind = 'ai_policy'
UNION ALL
SELECT w.kind::text AS kind, w.id::uuid AS id, (g.group_name || ' · ' || g.model)::text FROM wanted w JOIN ai_user_model_grants g ON g.id = w.id AND g.org_id = sqlc.arg(org_id)::uuid WHERE w.kind = 'ai_policy'
UNION ALL
SELECT w.kind::text AS kind, w.id::uuid AS id, ag.name::text FROM wanted w JOIN agent_groups ag ON ag.id = w.id AND ag.org_id = sqlc.arg(org_id)::uuid WHERE w.kind = 'ai_policy'
UNION ALL
SELECT w.kind::text AS kind, w.id::uuid AS id, ug.name::text FROM wanted w JOIN user_groups ug ON ug.id = w.id AND ug.org_id = sqlc.arg(org_id)::uuid WHERE w.kind = 'ai_policy'
UNION ALL
SELECT w.kind::text AS kind, w.id::uuid AS id, d.name::text FROM wanted w JOIN devices d ON d.id = w.id AND d.org_id = sqlc.arg(org_id)::uuid WHERE w.kind = 'ai_policy'
UNION ALL
SELECT w.kind::text AS kind, w.id::uuid AS id, o.name::text FROM wanted w JOIN organizations o ON o.id = w.id AND o.id = sqlc.arg(org_id)::uuid WHERE w.kind = 'ai_policy'
UNION ALL
-- Shared (assigned) Vault credentials are named; a personal credential's title stays private (OBS-UX-1).
SELECT w.kind::text AS kind, w.id::uuid AS id, v.title::text FROM wanted w JOIN vault_entries v ON v.id = w.id AND v.org_id = sqlc.arg(org_id)::uuid AND v.visibility = 'assigned' WHERE w.kind = 'vault_entry';

-- name: ResolveDeploymentAuditTargetNames :many
-- lint:cross-org — the deployment feed's targets (OBS-UX-1 D6): people and organizations only. The
-- handler admits deployment administrators only.
-- lint:allow-deleted — a removed person or organization stays named in the events that acted on it.
WITH wanted AS (
  SELECT unnest(sqlc.arg(kinds)::text[]) AS kind, unnest(sqlc.arg(ids)::uuid[]) AS id
)
SELECT w.kind::text AS kind, w.id::uuid AS id, u.email::text AS name FROM wanted w JOIN users u ON u.id = w.id WHERE w.kind = 'user'
UNION ALL
SELECT w.kind::text AS kind, w.id::uuid AS id, o.name::text FROM wanted w JOIN organizations o ON o.id = w.id WHERE w.kind IN ('organization', 'org');
