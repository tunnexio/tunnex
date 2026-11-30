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

// Set upserts a provider config, sealing the client secret before storage, and
// records an sso.config_updated audit event in the SAME transaction (so a
// high-privilege config change is never invisible to the audit log). The audit
// metadata carries only NON-SECRET fields (provider, client_id, enabled, and the
// keyed 12-hex fingerprint) — never the secret or the sealed bytes.
func (c *ConfigService) Set(ctx context.Context, actor, orgID uuid.UUID, provider, clientID, clientSecret, tenantID string, enabled bool, allowedDomains []string) error {
	domains, err := NormalizeAllowedDomains(provider, allowedDomains)
	if err != nil {
		return err
	}
	sealed, err := c.sealer.Seal([]byte(clientSecret))
	if err != nil {
		return err
	}
	fingerprint := c.sealer.Fingerprint([]byte(clientSecret))
	var tid *string
	if tenantID != "" {
		tid = &tenantID
	}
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
			map[string]any{"provider": provider, "client_id": clientID, "enabled": enabled, "secret_fingerprint": fingerprint, "allowed_domains": domains})
	})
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
