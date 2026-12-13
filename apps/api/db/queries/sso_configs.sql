-- name: UpsertSSOConfig :one
INSERT INTO sso_configs (org_id, provider, client_id, client_secret_sealed, secret_fingerprint, tenant_id, enabled, allowed_domains)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
ON CONFLICT (org_id, provider) DO UPDATE
    SET client_id = EXCLUDED.client_id,
        client_secret_sealed = EXCLUDED.client_secret_sealed,
        secret_fingerprint = EXCLUDED.secret_fingerprint,
        tenant_id = EXCLUDED.tenant_id,
        enabled = EXCLUDED.enabled,
        allowed_domains = EXCLUDED.allowed_domains
RETURNING *;

-- name: UpdateSSOConfigKeepSecret :one
-- SSO-UX-1 D6: a save that carries no secret changes everything else and keeps the stored sealed secret
-- and its fingerprint. No row means there is no secret to keep; the caller refuses the save.
UPDATE sso_configs
SET client_id = $3,
    tenant_id = $4,
    enabled = $5,
    allowed_domains = $6
WHERE org_id = $1 AND provider = $2
RETURNING *;

-- name: DisableSSOConfig :one
-- SSO-UX-1 D21: turn a provider's sign-in off and write nothing else. This is the one thing a save may
-- do with a lapsed licence, so it is a statement that cannot do more.
UPDATE sso_configs
SET enabled = false
WHERE org_id = $1 AND provider = $2
RETURNING *;

-- name: DeleteDisabledSSOConfig :one
-- SSO-UX-1 D16: remove a provider's configuration and its sealed secret. Only a disabled one is removed,
-- in the statement itself, so a configuration enabled at the same moment is not deleted. Rows of
-- sso_provider_identities are not touched: configuring the same tenant again lets the same people sign in.
DELETE FROM sso_configs
WHERE org_id = $1 AND provider = $2 AND enabled = false
RETURNING *;

-- name: GetSSOConfig :one
SELECT * FROM sso_configs
WHERE org_id = $1 AND provider = $2;

-- name: ListEnabledSSOOrgsByProvider :many
-- lint:cross-org — SSO start has NO org context: the login page must not ask a human to
-- type their tenant, so an omitted slug resolves the SOLE org with this provider enabled.
-- ⛔ LIMIT 2, NEVER `ORDER BY ... LIMIT 1`. One row is the answer; two rows are AMBIGUITY and
-- the caller REJECTS. A LIMIT 1 here would silently pick one tenant's IdP for another's user.
SELECT org_id FROM sso_configs
WHERE provider = $1 AND enabled = true
LIMIT 2;

-- name: GetEnabledSSOConfigByProvider :one
-- lint:cross-org — SSO callback resolves the config by (provider, client_id)
-- before an org context exists; org_id is a column on the returned row.
SELECT * FROM sso_configs
WHERE provider = $1 AND client_id = $2 AND enabled = true;

-- name: ListEnabledSSOProviders :many
-- SSO-SEC-1 D5: the providers a member of this organization can link.
SELECT provider FROM sso_configs
WHERE org_id = $1 AND enabled = true
ORDER BY provider;

-- name: GetSSOProviderIdentity :one
-- SSO-SEC-1 D1: the account bound to this organization's provider identity.
SELECT user_id FROM sso_provider_identities
WHERE org_id = $1 AND provider = $2 AND issuer = $3 AND subject = $4;

-- name: InsertSSOProviderIdentity :exec
INSERT INTO sso_provider_identities (org_id, provider, issuer, subject, user_id)
VALUES ($1, $2, $3, $4, $5);

-- name: DeleteSSOProviderIdentityForUser :exec
-- SSO-SEC-1 D5: linking again replaces the person's earlier identity for this provider.
DELETE FROM sso_provider_identities
WHERE org_id = $1 AND provider = $2 AND user_id = $3;

-- name: ListSSOProviderLinks :many
-- SSO-SEC-1 D5: which of this organization's providers the person has linked.
SELECT provider FROM sso_provider_identities
WHERE org_id = $1 AND user_id = $2;

-- name: UserHasSSOIdentity :one
-- lint:cross-org SSO-SEC-1 D4: "has another way to sign in" is a fact about the account, in any
-- organization: a bound provider identity or a connection identity.
SELECT EXISTS(
    SELECT 1 FROM sso_provider_identities p WHERE p.user_id = $1
    UNION ALL
    SELECT 1 FROM sso_connection_identities c WHERE c.user_id = $1
);

-- name: IsSSOLegacyAttachCandidate :one
-- lint:cross-org SSO-SEC-1 D4: recorded once by the migration, per account.
SELECT EXISTS(SELECT 1 FROM sso_legacy_attach_candidates WHERE user_id = $1);

-- name: DeleteSSOLegacyAttachCandidate :exec
-- lint:cross-org SSO-SEC-1 D4: attached or linked once, never attached by email again.
DELETE FROM sso_legacy_attach_candidates WHERE user_id = $1;
