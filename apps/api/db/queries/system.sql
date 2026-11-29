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
