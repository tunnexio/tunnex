-- SSO-SEC-1 D1: a Google or Microsoft sign-in is bound to the provider's own identifier.
-- The issuer is part of the key: a configuration pointed at another tenant matches nothing.
CREATE TABLE sso_provider_identities (
    org_id     uuid NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    provider   text NOT NULL CHECK (provider IN ('google', 'microsoft')),
    issuer     text NOT NULL,
    subject    text NOT NULL,
    user_id    uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, provider, issuer, subject),
    UNIQUE (org_id, provider, user_id)
);
CREATE INDEX sso_provider_identities_user_id_idx ON sso_provider_identities (user_id);

-- SSO-SEC-1 D4: the accounts that existed before this upgrade and had no password. Only these may be
-- attached to a first sign-in by email, once, and only under the conditions checked at sign-in.
-- A fresh install records none.
CREATE TABLE sso_legacy_attach_candidates (
    user_id uuid PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE
);
INSERT INTO sso_legacy_attach_candidates (user_id)
SELECT id FROM users WHERE password_hash IS NULL AND deleted_at IS NULL;

-- SSO-SEC-1 D7: allowed email domains of a Google configuration. Empty: only existing members sign in.
ALTER TABLE sso_configs ADD COLUMN allowed_domains text[] NOT NULL DEFAULT '{}';
