package sso

import (
	"context"
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tunnexio/tunnex/apps/api/db/sqlc"
	"github.com/tunnexio/tunnex/apps/api/internal/apierr"
	"github.com/tunnexio/tunnex/apps/api/internal/crypto"
)

// Config is a decrypted per-org SSO provider configuration.
type Config struct {
	OrgID        uuid.UUID
	Provider     string
	ClientID     string
	ClientSecret string // decrypted; never persisted in the clear
	TenantID     string // microsoft only (pinned Entra tenant); empty otherwise
	Enabled      bool
	// AllowedDomains is SSO-SEC-1 D7, Google only. Not empty: every sign-in must have a verified email
	// in one of them. Empty: only people who are already members sign in.
	AllowedDomains []string
}

// NormalizeAllowedDomains validates a domain list for a provider configuration (SSO-SEC-1 D7).
func NormalizeAllowedDomains(provider string, domains []string) ([]string, error) {
	out := []string{}
	for _, raw := range domains {
		d := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(raw), "@"))
		if d == "" {
			continue
		}
		if len(d) > 253 || !allowedDomainShape.MatchString(d) {
			return nil, apierr.BadRequest("invalid_allowed_domains", "an allowed domain must be a plain domain name such as example.com")
		}
		if !slices.Contains(out, d) {
			out = append(out, d)
		}
	}
	if len(out) > 50 {
		return nil, apierr.BadRequest("invalid_allowed_domains", "at most 50 allowed domains")
	}
	if len(out) > 0 && provider != "google" {
		return nil, apierr.BadRequest("invalid_allowed_domains", "allowed domains apply to Google sign-in only; Microsoft sign-in is limited to the tenant")
	}
	return out, nil
}

var allowedDomainShape = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$`)

// domainAllowed reports whether the email's domain is exactly one of the allowed domains.
func domainAllowed(domains []string, email string) bool {
	at := strings.LastIndex(email, "@")
	if at < 0 {
		return false
	}
	return slices.Contains(domains, strings.ToLower(email[at+1:]))
}

// ConfigService reads/writes per-org SSO config, sealing the client secret at
// rest with the bootstrap master key (S0.3) — its first real payload.
type ConfigService struct {
	pool   *pgxpool.Pool // nil in tests (tx-scoped q injected); used to make Set atomic
	q      *sqlc.Queries
	sealer *crypto.Sealer
}

// NewConfigService builds a config service.
func NewConfigService(pool *pgxpool.Pool, sealer *crypto.Sealer) *ConfigService {
	return &ConfigService{pool: pool, q: sqlc.New(pool), sealer: sealer}
}

// forQueries lets tests inject a tx-scoped querier.
func newConfigService(q *sqlc.Queries, sealer *crypto.Sealer) *ConfigService {
	return &ConfigService{q: q, sealer: sealer}
}

// withTx runs fn in a transaction so the upsert + audit row are atomic. When the
// service was built with a tx-scoped querier (tests), fn runs on it directly.
func (c *ConfigService) withTx(ctx context.Context, fn func(*sqlc.Queries) error) error {
	if c.pool == nil {
		return fn(c.q)
	}
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx) //nolint:errcheck // no-op after Commit
	if err := fn(sqlc.New(tx)); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// microsoftTenantForSave is the D5 tenant rule as it applies to a save.
//
// The rule belongs to a configuration that is saved as enabled. Configurations stored before the rule
// may have no tenant; they are refused at sign-in, and an administrator must be able to turn one off.
// So a save with enabled=false and NO tenant is accepted. A tenant that is typed in is always held to
// the rule, enabled or not: a shared endpoint (common, organizations, consumers) is never stored by a
// save. Sign-in applies RequireMicrosoftTenant itself, so nothing that this lets through can sign in.
func microsoftTenantForSave(tenantID string, enabled bool) (string, error) {
	tenantID = strings.TrimSpace(tenantID)
	if !enabled && tenantID == "" {
		return "", nil
	}
	return RequireMicrosoftTenant(tenantID)
}

// Set upserts a provider config, sealing the client secret before storage, and
// records an sso.config_updated audit event in the SAME transaction (so a
// high-privilege config change is never invisible to the audit log). The audit
// metadata carries only NON-SECRET fields (provider, client_id, tenant_id, enabled, the
// keyed 12-hex fingerprint and whether the secret was replaced) — never the secret or the sealed bytes.
//
// SSO-UX-1 D5: the client ID and the tenant are trimmed, and a Microsoft configuration saved as enabled
// must name its own tenant (the rule sign-in applies, RequireMicrosoftTenant). See microsoftTenantForSave
// for the one case that is let through.
//
// SSO-UX-1 D6: an empty clientSecret keeps the stored sealed secret and its fingerprint and saves
// everything else. With no stored row there is nothing to keep, and the save is refused.
func (c *ConfigService) Set(ctx context.Context, actor, orgID uuid.UUID, provider, clientID, clientSecret, tenantID string, enabled bool, allowedDomains []string) error {
	domains, err := NormalizeAllowedDomains(provider, allowedDomains)
	if err != nil {
		return err
	}
	clientID = strings.TrimSpace(clientID)
	if clientID == "" {
		return apierr.BadRequest("invalid_request", "client ID is required")
	}
	tenantID = strings.TrimSpace(tenantID)
	if provider == "microsoft" {
		if tenantID, err = microsoftTenantForSave(tenantID, enabled); err != nil {
			return err
		}
	}
	var tid *string
	if tenantID != "" {
		tid = &tenantID
	}
	if clientSecret == "" {
		return c.withTx(ctx, func(q *sqlc.Queries) error {
			// One statement, so a secret replaced by a concurrent save is never written back.
			row, e := q.UpdateSSOConfigKeepSecret(ctx, sqlc.UpdateSSOConfigKeepSecretParams{
				OrgID: orgID, Provider: provider, ClientID: clientID, TenantID: tid, Enabled: enabled, AllowedDomains: domains,
			})
			if errors.Is(e, pgx.ErrNoRows) {
				return apierr.BadRequest("sso_secret_required", "a client secret is required the first time a provider is configured")
			}
			if e != nil {
				return e
			}
			return audit(ctx, q, orgID, &actor, "sso.config_updated", "sso_config", provider,
				configAudit(provider, clientID, tenantID, enabled, row.SecretFingerprint, false, domains))
		})
	}
	sealed, err := c.sealer.Seal([]byte(clientSecret))
	if err != nil {
		return err
	}
	fingerprint := c.sealer.Fingerprint([]byte(clientSecret))
	return c.withTx(ctx, func(q *sqlc.Queries) error {
		if _, e := q.UpsertSSOConfig(ctx, sqlc.UpsertSSOConfigParams{
			OrgID:              orgID,
			Provider:           provider,
			ClientID:           clientID,
			ClientSecretSealed: []byte(sealed),
			// Keyed proof-of-secret stored alongside the sealed value so the settings
			// UI can show it without ever unsealing the secret (S4.5).
			SecretFingerprint: fingerprint,
			TenantID:          tid,
			Enabled:           enabled,
			AllowedDomains:    domains,
		}); e != nil {
			return e
		}
		return audit(ctx, q, orgID, &actor, "sso.config_updated", "sso_config", provider,
			configAudit(provider, clientID, tenantID, enabled, fingerprint, true, domains))
	})
}

// Disable turns a provider's sign-in off and changes nothing else (SSO-UX-1 D21): the client ID, the
// secret, the tenant and the allowed domains stay as stored. It is audited as the save it is, with the
// stored values and secret_replaced false.
func (c *ConfigService) Disable(ctx context.Context, actor, orgID uuid.UUID, provider string) error {
	return c.withTx(ctx, func(q *sqlc.Queries) error {
		row, err := q.DisableSSOConfig(ctx, sqlc.DisableSSOConfigParams{OrgID: orgID, Provider: provider})
		if errors.Is(err, pgx.ErrNoRows) {
			return apierr.NotFound("sso_not_configured", "SSO is not configured for this provider")
		}
		if err != nil {
			return err
		}
		tenantID := ""
		if row.TenantID != nil {
			tenantID = *row.TenantID
		}
		return audit(ctx, q, orgID, &actor, "sso.config_updated", "sso_config", provider,
			configAudit(provider, row.ClientID, tenantID, false, row.SecretFingerprint, false, row.AllowedDomains))
	})
}

// Remove deletes a provider's configuration and its sealed secret (SSO-UX-1 D16), and records
// sso.config_removed in the same transaction. Only a disabled configuration is removed: an enabled one is
// refused with sso_enabled, so sign-in is turned off first, on purpose. The links between people and
// their provider accounts (sso_provider_identities) are kept; a later save for the same tenant lets the
// same people sign in. After a removal the next save is a first save and needs a secret.
func (c *ConfigService) Remove(ctx context.Context, actor, orgID uuid.UUID, provider string) error {
	return c.withTx(ctx, func(q *sqlc.Queries) error {
		row, err := q.DeleteDisabledSSOConfig(ctx, sqlc.DeleteDisabledSSOConfigParams{OrgID: orgID, Provider: provider})
		if errors.Is(err, pgx.ErrNoRows) {
			// Nothing was deleted: there is no row, or the row is enabled.
			if _, e := q.GetSSOConfig(ctx, sqlc.GetSSOConfigParams{OrgID: orgID, Provider: provider}); errors.Is(e, pgx.ErrNoRows) {
				return apierr.NotFound("sso_not_configured", "SSO is not configured for this provider")
			} else if e != nil {
				return e
			}
			return apierr.New(409, "sso_enabled", "Disable sign-in before removing it.")
		}
		if err != nil {
			return err
		}
		tenantID := ""
		if row.TenantID != nil {
			tenantID = *row.TenantID
		}
		return audit(ctx, q, orgID, &actor, "sso.config_removed", "sso_config", provider,
			map[string]any{"provider": provider, "client_id": row.ClientID, "tenant_id": tenantID})
	})
}

// configAudit is the metadata of sso.config_updated: what was saved, and never the secret or its sealed
// bytes. tenant_id is the tenant as stored (empty for Google). secret_replaced says whether this save
// carried a new secret; when false the fingerprint is the kept secret's, so a save that changes only the
// tenant or the client ID is told apart from one that changes nothing.
func configAudit(provider, clientID, tenantID string, enabled bool, fingerprint string, secretReplaced bool, domains []string) map[string]any {
	return map[string]any{
		"provider": provider, "client_id": clientID, "tenant_id": tenantID, "enabled": enabled,
		"secret_fingerprint": fingerprint, "secret_replaced": secretReplaced, "allowed_domains": domains,
	}
}

// ConfigView is the non-secret projection of a provider config for display.
// It deliberately carries NO client secret (sealed or plaintext) — only the
// keyed fingerprint that proves which secret is stored.
type ConfigView struct {
	Provider          string
	ClientID          string
	TenantID          string
	SecretFingerprint string
	Enabled           bool
	AllowedDomains    []string
	UpdatedAt         time.Time
}

// View returns the display projection for (org, provider) WITHOUT decrypting the
// secret — the secret never leaves the seal on a read path.
func (c *ConfigService) View(ctx context.Context, orgID uuid.UUID, provider string) (ConfigView, error) {
	row, err := c.q.GetSSOConfig(ctx, sqlc.GetSSOConfigParams{OrgID: orgID, Provider: provider})
	if errors.Is(err, pgx.ErrNoRows) {
		return ConfigView{}, apierr.NotFound("sso_not_configured", "SSO is not configured for this provider")
	}
	if err != nil {
		return ConfigView{}, err
	}
	tenantID := ""
	if row.TenantID != nil {
		tenantID = *row.TenantID
	}
	return ConfigView{
		Provider:          row.Provider,
		ClientID:          row.ClientID,
		TenantID:          tenantID,
		SecretFingerprint: row.SecretFingerprint,
		Enabled:           row.Enabled,
		AllowedDomains:    row.AllowedDomains,
		UpdatedAt:         row.UpdatedAt,
	}, nil
}

// Get returns the decrypted config for (org, provider).
func (c *ConfigService) Get(ctx context.Context, orgID uuid.UUID, provider string) (Config, error) {
	row, err := c.q.GetSSOConfig(ctx, sqlc.GetSSOConfigParams{OrgID: orgID, Provider: provider})
	if errors.Is(err, pgx.ErrNoRows) {
		return Config{}, apierr.NotFound("sso_not_configured", "SSO is not configured for this provider")
	}
	if err != nil {
		return Config{}, err
	}
	secret, err := c.sealer.Open(string(row.ClientSecretSealed))
	if err != nil {
		return Config{}, err
	}
	tenantID := ""
	if row.TenantID != nil {
		tenantID = *row.TenantID
	}
	return Config{
		OrgID:          row.OrgID,
		Provider:       row.Provider,
		ClientID:       row.ClientID,
		ClientSecret:   string(secret),
		TenantID:       tenantID,
		Enabled:        row.Enabled,
		AllowedDomains: row.AllowedDomains,
	}, nil
}
