-- name: GenerateID :one
-- Returns a fresh time-ordered UUIDv7 from the database. Demonstrates the sqlc
-- pipeline and the uuid override; callers may also generate v7 ids in Go.
SELECT uuid_generate_v7() AS id;

-- name: GetSystemSetting :one
SELECT value FROM system_settings WHERE key = $1;

-- name: UpsertSystemSetting :exec
INSERT INTO system_settings (key, value) VALUES ($1, $2)
ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value;

-- name: SetGatewayControlURL :one
-- OBS-SEC-1 D1: the setting and its deployment audit row are one statement. Saving the address that
-- is already stored writes no audit row. org_id is NULL: the address belongs to the deployment.
WITH previous AS (
    SELECT value FROM system_settings WHERE key = 'gateway_control_url'
), saved AS (
    INSERT INTO system_settings (key, value) VALUES ('gateway_control_url', sqlc.arg('url')::text)
    ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value
    RETURNING value
), audited AS (
    INSERT INTO audit_logs (actor_user_id, action, target_type, target_id, metadata)
    SELECT sqlc.arg('actor_user_id')::uuid, 'gateway_endpoint.updated', 'gateway_endpoint', 'deployment',
           jsonb_build_object('previous_url', COALESCE((SELECT value FROM previous), ''), 'url', sqlc.arg('url')::text)
    WHERE NOT EXISTS (SELECT 1 FROM previous WHERE value = sqlc.arg('url')::text)
    RETURNING id
)
SELECT saved.value, (SELECT count(*) FROM audited)::bigint AS audited FROM saved;

-- name: SetBackupSchedule :one
-- BKP-UX-1 D9: the scheduled-backup setting and its deployment audit row are one statement. The
-- value is `<schedule>:<keep>`; an install with no row has `daily:7`, so saving what is already in
-- effect writes no audit row. org_id is NULL: the setting belongs to the deployment.
WITH previous AS (
    SELECT COALESCE((SELECT value FROM system_settings WHERE key = 'backup_schedule'), 'daily:7') AS value
), saved AS (
    INSERT INTO system_settings (key, value) VALUES ('backup_schedule', sqlc.arg('value')::text)
    ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value
    RETURNING value
), audited AS (
    INSERT INTO audit_logs (actor_user_id, action, target_type, target_id, metadata)
    SELECT sqlc.arg('actor_user_id')::uuid, 'control_plane.backup_schedule_updated', 'control_plane_backup', 'deployment',
           jsonb_build_object(
               'previous_schedule', split_part(previous.value, ':', 1),
               'previous_keep', CASE WHEN previous.value ~ '^[a-z]+:[0-9]{1,2}$' THEN split_part(previous.value, ':', 2)::int END,
               'schedule', sqlc.arg('schedule')::text, 'keep', sqlc.arg('keep')::int)
    FROM previous
    WHERE previous.value <> sqlc.arg('value')::text
    RETURNING id
)
SELECT saved.value, (SELECT count(*) FROM audited)::bigint AS audited FROM saved;

-- name: RecordBackupRestore :one
-- BKP-UX-1 D14: the host's index says when the database was last restored; the restored database
-- cannot know. The time the control plane has recorded is kept in system_settings, and the audit
-- row is written in the same statement only when the index names a different time, so a restore is
-- recorded once, across API replicas and restarts. The comparison is "different", not "newer": the
-- database may itself be a restored one that remembers an older restore. The dump's name is left
-- out when the host could not give one.
WITH saved AS (
    INSERT INTO system_settings (key, value) VALUES ('backup_restore_recorded', sqlc.arg('restored_at')::text)
    ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value
    WHERE system_settings.value <> EXCLUDED.value
    RETURNING value
), audited AS (
    INSERT INTO audit_logs (actor_system, action, target_type, target_id, metadata)
    SELECT 'backup-restore', 'backup.restored', 'control_plane_backup', 'deployment',
           jsonb_strip_nulls(jsonb_build_object('restored_at', saved.value, 'dump', NULLIF(sqlc.arg('dump')::text, '')))
    FROM saved
    RETURNING id
)
SELECT (SELECT count(*) FROM audited)::bigint AS audited;

-- name: SetBackupDestination :one
-- BKP-UX-2 D3/D4: the sealed cloud-copy destination and its deployment audit row are one statement.
-- The value is the master-key sealer's output; the audit metadata is built by the caller and holds no
-- secret, endpoint or bucket. org_id is NULL: the setting belongs to the deployment.
WITH saved AS (
    INSERT INTO system_settings (key, value) VALUES ('backup_destination', sqlc.arg('sealed')::text)
    ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value
    RETURNING key
), audited AS (
    INSERT INTO audit_logs (actor_user_id, action, target_type, target_id, metadata)
    SELECT sqlc.arg('actor_user_id')::uuid, 'control_plane.backup_destination_updated', 'control_plane_backup', 'deployment',
           sqlc.arg('metadata')::jsonb
    FROM saved
    RETURNING id
)
SELECT (SELECT count(*) FROM audited)::bigint AS audited;

-- name: ClearBackupDestination :one
-- BKP-UX-2 D3: removing the destination turns cloud copies off. Audited only when there was one.
WITH removed AS (
    DELETE FROM system_settings WHERE key = 'backup_destination'
    RETURNING key
), audited AS (
    INSERT INTO audit_logs (actor_user_id, action, target_type, target_id, metadata)
    SELECT sqlc.arg('actor_user_id')::uuid, 'control_plane.backup_destination_updated', 'control_plane_backup', 'deployment',
           sqlc.arg('metadata')::jsonb
    FROM removed
    RETURNING id
)
SELECT (SELECT count(*) FROM audited)::bigint AS audited;

-- name: SetBackupRestoreTest :one
-- BKP-UX-3 D5: the restore-test setting (off, weekly, monthly) and its deployment audit row are one
-- statement. With no row (or a value that is not understood) the setting in effect is the default
-- the caller passes as `effective`, so saving what is already in effect writes no audit row. Its own
-- row: the schedule's value keeps the strict form older host scripts parse.
WITH previous AS (
    SELECT COALESCE((SELECT value FROM system_settings WHERE key = 'backup_restore_test' AND value IN ('off', 'weekly', 'monthly')),
                    sqlc.arg('effective')::text) AS value
), saved AS (
    INSERT INTO system_settings (key, value) VALUES ('backup_restore_test', sqlc.arg('value')::text)
    ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value
    RETURNING value
), audited AS (
    INSERT INTO audit_logs (actor_user_id, action, target_type, target_id, metadata)
    SELECT sqlc.arg('actor_user_id')::uuid, 'control_plane.backup_restore_test_updated', 'control_plane_backup', 'deployment',
           jsonb_build_object('previous_restore_test', previous.value, 'restore_test', sqlc.arg('value')::text)
    FROM previous
    WHERE previous.value <> sqlc.arg('value')::text
    RETURNING id
)
SELECT saved.value, (SELECT count(*) FROM audited)::bigint AS audited FROM saved;

-- name: DefaultBackupAlertOrganization :one
-- BKP-UX-3 D9: with no saved choice, backup alerts go to the oldest live organization an active
-- deployment administrator owns: the one created at first setup on every ordinary install.
SELECT o.id, o.name
FROM organizations o
JOIN memberships m ON m.org_id = o.id
JOIN users u ON u.id = m.user_id
WHERE o.deleted_at IS NULL AND u.cp_admin AND u.deleted_at IS NULL AND u.status = 'active'
  AND m.role = 'owner' AND m.access_revoked_at IS NULL
ORDER BY o.created_at, o.id
LIMIT 1;

-- name: SetBackupAlertOrganization :one
-- lint:allow-deleted
-- The organization lookups only name the previous and new organization in the audit row; the previous
-- one may have been deleted since, and its name is still what the record should say. The handler has
-- already refused a deleted target.
-- BKP-UX-3 D9: the one organization that receives backup alerts, and its deployment audit row, in one
-- statement. `effective` is the organization in effect before the change (the saved one or the
-- default); choosing it again writes no audit row.
WITH previous AS (
    SELECT sqlc.arg('effective')::text AS value
), saved AS (
    INSERT INTO system_settings (key, value) VALUES ('backup_alert_org', sqlc.arg('organization_id')::uuid::text)
    ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value
    RETURNING value
), audited AS (
    INSERT INTO audit_logs (actor_user_id, action, target_type, target_id, metadata)
    SELECT sqlc.arg('actor_user_id')::uuid, 'control_plane.backup_alert_org_updated', 'control_plane_backup', 'deployment',
           jsonb_strip_nulls(jsonb_build_object(
               'previous_organization_id', NULLIF(previous.value, ''),
               'previous_organization_name', (SELECT name FROM organizations WHERE id::text = previous.value),
               'organization_id', sqlc.arg('organization_id')::uuid::text,
               'organization_name', (SELECT name FROM organizations WHERE id = sqlc.arg('organization_id')::uuid)))
    FROM previous
    WHERE previous.value <> sqlc.arg('organization_id')::uuid::text
    RETURNING id
)
SELECT saved.value, (SELECT count(*) FROM audited)::bigint AS audited FROM saved;
