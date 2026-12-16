package sso

import (
	"context"
	"crypto/sha256"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tunnexio/tunnex/apps/api/db/sqlc"
	"github.com/tunnexio/tunnex/apps/api/internal/accountaudit"
	"github.com/tunnexio/tunnex/apps/api/internal/apierr"
	"github.com/tunnexio/tunnex/apps/api/internal/licence"
	applog "github.com/tunnexio/tunnex/apps/api/internal/log"
	"github.com/tunnexio/tunnex/apps/api/internal/publicurl"
	"github.com/tunnexio/tunnex/apps/api/internal/rbac"
)

// ProviderFactory builds a Provider from a decrypted Config (injectable for tests).
type ProviderFactory func(ctx context.Context, cfg Config, redirectURL string) (Provider, error)

// DefaultProviderFactory maps a config to its provider. Adding Microsoft is one
// case: config (TenantID) + adapter (NewMicrosoft) — no change to the shared flow.
// NormalizerFor returns the claims normalizer of a provider, nil for an unknown one. It is what turns a
// verified token into an Identity, so a test that stands in another issuer still runs the real rules.
func NormalizerFor(provider string) Normalizer {
	switch provider {
	case "google":
		return googleNormalizer
	case "microsoft":
		return microsoftNormalizer
	}
	return nil
}

func DefaultProviderFactory(ctx context.Context, cfg Config, redirectURL string) (Provider, error) {
	switch cfg.Provider {
	case "google":
		return NewGoogle(ctx, cfg.ClientID, cfg.ClientSecret, redirectURL)
	case "microsoft":
		return NewMicrosoft(ctx, cfg.TenantID, cfg.ClientID, cfg.ClientSecret, redirectURL)
	default:
		return nil, apierr.BadRequest("unknown_provider", "unknown SSO provider: "+cfg.Provider)
	}
}

// Service orchestrates the SSO login flow.
type Service struct {
	pool    *pgxpool.Pool
	q       *sqlc.Queries
	configs *ConfigService
	flows   *FlowStore
	factory ProviderFactory
	// Internal provider seam for isolated signed-token integration tests; no runtime override.
	connectionFactory func(context.Context, sqlc.SsoConnection) (Provider, error)
	baseURL           string
	logger            *slog.Logger
	// licence answers "may this deployment still ONBOARD somebody through SSO". ⚠ nil => permitted, the
	// fail-open default every other consumer uses: a deployment that upgrades into this code keeps working.
	licence *licence.Manager
}

// WithLicence wires the entitlement source. Optional; without it, onboarding is permitted.
func (s *Service) WithLicence(m *licence.Manager) *Service { s.licence = m; return s }

// mayOnboard reports whether SSO may bring a NEW person into this deployment.
//
// ⛔ THIS IS NOT "MAY SSO LOGIN WORK". Login is never gated and must never be — an org whose only identity
// source is Entra would otherwise lose access to the screen where the licence is renewed, and the refusal
// would delete the remedy along with the capability.
//
// ⭐ WHAT IT GATES IS ADMISSION: minting a local account for an identity we have never seen (JIT), and
// auto-joining a captured domain. Both CREATE something; neither is something an existing person already
// depends on.
//
// ⭐ LIC-UX-1: SSO, JIT and domain auto-join are Community, so this answers yes in every tier and after
// any lapse. It is kept, keyed on FeatSSO, so moving SSO back to a paid tier stays a one-line change.
func (s *Service) mayOnboard() bool {
	return s.licence == nil || s.licence.Has(licence.FeatSSO, time.Now())
}

// NewService builds the SSO service.
func NewService(pool *pgxpool.Pool, configs *ConfigService, flows *FlowStore, factory ProviderFactory, baseURL string, logger *slog.Logger) *Service {
	return &Service{pool: pool, q: sqlc.New(pool), configs: configs, flows: flows, factory: factory, baseURL: baseURL, logger: logger}
}

// Configs exposes the config service (for the admin set-config endpoint).
func (s *Service) Configs() *ConfigService { return s.configs }

func (s *Service) redirectURL(provider string, contexts ...context.Context) string {
	ctx := context.Background()
	if len(contexts) > 0 {
		ctx = contexts[0]
	}
	return publicurl.From(ctx, s.baseURL) + "/api/v1/auth/sso/" + provider + "/callback"
}

// StartLogin builds the IdP redirect URL for org/provider and stores flow state. SSO-SEC-1 D8: the flow
// is tied to the browser that holds browserBinding; the callback completes only with the same value.
func (s *Service) StartLogin(ctx context.Context, orgID uuid.UUID, provider, next, browserBinding string) (string, error) {
	return s.start(ctx, orgID, provider, next, browserBinding, uuid.Nil, flowModeLogin)
}

// StartTest starts a test sign-in (SSO-UX-1 D15) for the signed-in administrator. It uses the saved
// configuration whether or not it is enabled, with the redirect address a real sign-in uses, so what is
// tested is what people will meet. The callback verifies the answer and stops: see testSignIn.
func (s *Service) StartTest(ctx context.Context, orgID uuid.UUID, provider string, actor uuid.UUID, browserBinding string) (string, error) {
	if actor == uuid.Nil {
		return "", apierr.New(401, "unauthorized", "sign in to test company sign-in")
	}
	return s.start(ctx, orgID, provider, "", browserBinding, actor, flowModeTest)
}

// StartLink starts the flow that binds the signed-in actor's own provider identity (SSO-SEC-1 D5).
func (s *Service) StartLink(ctx context.Context, orgID uuid.UUID, provider string, actor uuid.UUID, browserBinding string) (string, error) {
	if actor == uuid.Nil {
		return "", apierr.New(401, "unauthorized", "sign in to link company sign-in")
	}
	return s.start(ctx, orgID, provider, "", browserBinding, actor, flowModeLink)
}

// start stores a browser-bound flow and returns the provider's address. actor is the signed-in account a
// link or test flow belongs to, uuid.Nil for a sign-in. Only a test may use a configuration that is not
// enabled.
func (s *Service) start(ctx context.Context, orgID uuid.UUID, provider, next, browserBinding string, actor uuid.UUID, mode string) (string, error) {
	next, e := SafeInternalReturn(next)
	if e != nil {
		return "", e
	}
	if len(browserBinding) < 32 {
		return "", apierr.BadRequest("invalid_state", "browser binding required")
	}
	cfg, err := s.configs.Get(ctx, orgID, provider)
	if err != nil {
		return "", err
	}
	if !cfg.Enabled && mode != flowModeTest {
		return "", apierr.NotFound("sso_not_configured", "SSO is not enabled for this provider")
	}
	prov, err := s.factory(ctx, cfg, s.redirectURL(provider, ctx))
	if err != nil {
		return "", s.providerUnavailable(provider, err)
	}
	state, err := RandomToken()
	if err != nil {
		return "", err
	}
	nonce, err := RandomToken()
	if err != nil {
		return "", err
	}
	verifier, challenge, err := PKCE()
	if err != nil {
		return "", err
	}
	if (mode == flowModeLogin) != (actor == uuid.Nil) {
		return "", apierr.BadRequest("invalid_state", "the flow does not match its session")
	}
	if err := s.flows.Save(ctx, state, flowState{Next: next, Nonce: nonce, Verifier: verifier, OrgID: orgID, Provider: provider, PortalURL: publicurl.From(ctx, s.baseURL), BrowserHash: sha256.Sum256([]byte(browserBinding)), Mode: mode, Actor: actor}); err != nil {
		return "", err
	}
	return prov.AuthCodeURL(state, nonce, challenge), nil
}

// HandleCallback validates the browser-bound state, exchanges and verifies the code, and resolves the
// account by the provider's identifier (SSO-SEC-1). actor is the signed-in browser session, if any; it
// matters only to a link flow. On refusal the result still carries the flow's return, portal and mode so
// the caller can land the person on the right page.
func (s *Service) HandleCallback(ctx context.Context, provider, code, state, browserBinding string, actor uuid.UUID) (out LoginResult, err error) {
	fs, err := s.flows.Take(ctx, state, browserBinding)
	if errors.Is(err, ErrFlowBrowser) {
		return out, apierr.BadRequest("invalid_state", "finish sign-in in the browser where you started it")
	}
	if err != nil {
		return out, apierr.BadRequest("invalid_state", "the SSO login could not be verified; please try again")
	}
	out.Next, _ = SafeInternalReturn(fs.Next)
	out.PortalURL = fs.PortalURL
	out.OrgID = fs.OrgID
	out.Provider = fs.Provider
	out.Link = fs.Mode == flowModeLink
	out.Test = fs.Mode == flowModeTest
	if fs.Provider != provider {
		return out, apierr.BadRequest("invalid_state", "provider mismatch")
	}
	if (out.Link || out.Test) && (actor == uuid.Nil || actor != fs.Actor) {
		return out, apierr.New(409, "sso_test_stale", "the session that started this is no longer active")
	}
	if out.Test {
		// SSO-UX-1 D15. From here the flow is this administrator's, in this browser: the outcome is
		// audited, whatever it is, and nothing else is written.
		err = s.testSignIn(ctx, fs, provider, code, actor)
		if auditErr := s.auditTest(ctx, fs.OrgID, actor, provider, err); auditErr != nil && err == nil {
			err = auditErr
		}
		return out, err
	}
	identity, cfg, err := s.verifiedIdentity(ctx, fs, provider, code, false)
	if err != nil {
		return out, err
	}
	if out.Link {
		return out, s.linkIdentity(ctx, cfg, identity, actor)
	}
	resolved, e := s.resolveUser(ctx, cfg, identity)
	out.UserID, out.AppAuthEpoch, out.MFAVerifiedAt = resolved.UserID, resolved.AppAuthEpoch, resolved.MFAVerifiedAt
	return out, e
}

// verifiedIdentity is the part of a callback every flow shares: the provider must have returned a code,
// the configuration must still be there (and enabled, unless this is a test), and the code is exchanged
// and the ID token verified. A sign-in, a link and a test verify the provider's answer with this one
// function, so a test cannot pass where a sign-in would not.
func (s *Service) verifiedIdentity(ctx context.Context, fs flowState, provider, code string, allowDisabled bool) (Identity, Config, error) {
	// SSO-UX-1 D11, decided here: this point is reached only after the state was taken with the right
	// browser binding (and, for a link or a test, the right session), so the provider's `error` is
	// believed for this flow and for no other. Anything but the person's own cancellation is the
	// provider refusing. A code that came with an error is not exchanged.
	if refused := ProviderError(ctx); refused != "" && refused != "access_denied" {
		return Identity{}, Config{}, apierr.New(403, "sso_provider_refused", "the identity provider refused this sign-in")
	}
	if code == "" || ProviderError(ctx) != "" {
		return Identity{}, Config{}, apierr.BadRequest("sso_consent_denied", "sign-in was cancelled or the provider did not return an authorization code")
	}
	if fs.PortalURL != "" {
		ctx = publicurl.With(ctx, fs.PortalURL)
	}
	cfg, err := s.configs.Get(ctx, fs.OrgID, provider)
	if err != nil {
		return Identity{}, Config{}, err
	}
	if !cfg.Enabled && !allowDisabled {
		return Identity{}, Config{}, apierr.NotFound("sso_not_configured", "SSO is not enabled for this provider")
	}
	prov, err := s.factory(ctx, cfg, s.redirectURL(provider, ctx))
	if err != nil {
		return Identity{}, Config{}, s.providerUnavailable(provider, err)
	}
	identity, err := prov.Exchange(ctx, code, fs.Verifier, fs.Nonce)
	if err != nil {
		return Identity{}, Config{}, apierr.New(401, "sso_verification_failed", "could not verify the SSO login")
	}
	identity.Provider = provider
	return identity, cfg, nil
}

// testSignIn is the callback of a test (SSO-UX-1 D15). The provider's answer is verified as a sign-in's
// is, and the rules of admission that do not depend on a Tunnex account are applied (admitIdentity: an
// identified person, a verified email, and for Google the allowed domains; the tenant is pinned by the
// issuer check inside the exchange). Then it stops.
//
// ⛔ It never reaches resolveUser or linkIdentity. No account, membership or identity is read, created
// or changed for the person who signed in at the provider, and the result carries no account, so the
// caller has nothing to make a session from. The identity itself is dropped here: it is not returned,
// logged or audited.
//
// The administrator is checked again after the round trip, as a connection test does: still active,
// still a member, still allowed to save this configuration.
func (s *Service) testSignIn(ctx context.Context, fs flowState, provider, code string, actor uuid.UUID) error {
	identity, cfg, err := s.verifiedIdentity(ctx, fs, provider, code, true)
	if err != nil {
		return err
	}
	identity.Email = normalizeEmail(identity.Email)
	if err = admitIdentity(cfg, identity); err != nil {
		return err
	}
	account, err := s.q.GetUserByID(ctx, actor)
	if err != nil || account.Status != "active" {
		return apierr.New(403, "forbidden", "your account can no longer complete this operation")
	}
	membership, err := s.q.GetMembership(ctx, sqlc.GetMembershipParams{OrgID: fs.OrgID, UserID: actor})
	if err != nil || !rbac.CanAny(rbac.MembershipRoles(membership.Role, membership.Roles), rbac.PermOrgUpdate) {
		return apierr.New(403, "forbidden", "organization administrator access is required")
	}
	return nil
}

// auditTest records one sso.config_tested row: who tested which provider, and how it ended ("verified",
// or the code of the refusal). It says nothing about the identity the provider returned.
func (s *Service) auditTest(ctx context.Context, orgID, actor uuid.UUID, provider string, outcome error) error {
	result := "verified"
	if outcome != nil {
		result = "sso_failed"
		var refusal *apierr.Error
		if errors.As(outcome, &refusal) {
			result = refusal.Code
		}
	}
	return s.withTx(ctx, func(q *sqlc.Queries) error {
		return audit(ctx, q, orgID, &actor, "sso.config_tested", "sso_config", provider,
			map[string]any{"provider": provider, "outcome": result})
	})
}

type providerErrorKey struct{}

// WithProviderError hands the provider's `error` callback parameter to HandleCallback (SSO-UX-1 D11). It
// travels beside the request rather than in the signature so that the one place that may act on it is
// the service, after it has verified whose flow this is; a test sign-in's audit row then carries the
// code the browser is sent.
func WithProviderError(ctx context.Context, providerError string) context.Context {
	providerError = strings.TrimSpace(providerError)
	if providerError == "" {
		return ctx
	}
	return context.WithValue(ctx, providerErrorKey{}, providerError)
}

// ProviderError returns what WithProviderError stored, or "".
func ProviderError(ctx context.Context) string {
	v, _ := ctx.Value(providerErrorKey{}).(string)
	return v
}

// providerUnavailable is the answer when the provider could not be built for a sign-in (SSO-UX-1 D11).
// A typed refusal (a Microsoft configuration without its tenant) is returned as it is. Anything else is
// the provider not answering discovery: sso_discovery_failed, the code a connection already uses, so the
// sign-in page can say "could not be reached" where it said that sign-in failed. The transport error
// goes to the log, not into the answer.
func (s *Service) providerUnavailable(provider string, err error) error {
	var refusal *apierr.Error
	if errors.As(err, &refusal) {
		return err
	}
	if s.logger != nil {
		s.logger.Warn("sso_discovery_failed", slog.String("provider", provider), slog.String("error", applog.SafeText(err.Error())))
	}
	return apierr.BadRequest("sso_discovery_failed", "could not reach the identity provider")
}

func accountDeactivated() error {
	// The sentence password sign-in gives (auth.Authenticate).
	return apierr.New(403, "account_deactivated", "this account has been deactivated")
}

func linkRequired() error {
	return apierr.New(409, "sso_link_required",
		"an account with this email exists; sign in with your existing method and link company sign-in in Settings")
}

func membershipRequired() error {
	return apierr.New(403, "sso_membership_required",
		"this sign-in is for members of the organization; ask an administrator for an invitation")
}

// admitIdentity is what must hold for every sign-in and link of this identity, bound or not.
func admitIdentity(cfg Config, id Identity) error {
	if strings.TrimSpace(id.Subject) == "" || len(id.Subject) > 255 || id.Issuer == "" {
		return apierr.New(401, "sso_verification_failed", "the provider did not identify the person")
	}
	if !id.EmailVerified {
		return apierr.New(403, "idp_email_unverified", "the identity provider has not verified this email address")
	}
	// SSO-SEC-1 D7: a Google configuration with a domain list admits only those domains.
	if cfg.Provider == "google" && len(cfg.AllowedDomains) > 0 && !domainAllowed(cfg.AllowedDomains, id.Email) {
		return apierr.New(403, "sso_domain_not_allowed", "this email address is not in a domain the organization allows")
	}
	return nil
}

// resolveUser finds the account of a verified identity (SSO-SEC-1 D1 to D4).
func (s *Service) resolveUser(ctx context.Context, cfg Config, id Identity) (LoginResult, error) {
	id.Email = normalizeEmail(id.Email)
	id.AltEmail = normalizeEmail(id.AltEmail)
	if err := admitIdentity(cfg, id); err != nil {
		return LoginResult{}, err
	}
	orgID := cfg.OrgID
	var epoch int64
	var userID, refused uuid.UUID
	err := s.withTx(ctx, func(q *sqlc.Queries) error {
		// D1: the provider's identifier first. The email never decides who a bound person is.
		bound, err := q.GetSSOProviderIdentity(ctx, sqlc.GetSSOProviderIdentityParams{OrgID: orgID, Provider: cfg.Provider, Issuer: id.Issuer, Subject: id.Subject})
		if err == nil {
			account, e := q.GetUserByID(ctx, bound)
			if errors.Is(e, pgx.ErrNoRows) {
				return accountDeactivated() // deleted
			}
			if e != nil {
				return e
			}
			if account.Status != "active" {
				refused = account.ID
				return accountDeactivated()
			}
			// D2: no session through this organization's provider for a person it no longer holds.
			if _, e = q.GetMembership(ctx, sqlc.GetMembershipParams{OrgID: orgID, UserID: account.ID}); e != nil {
				if errors.Is(e, pgx.ErrNoRows) {
					return membershipRequired()
				}
				return e
			}
			userID, epoch = account.ID, account.AppAuthEpoch
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}

		local, err := q.GetUserByEmail(ctx, id.Email)
		if errors.Is(err, pgx.ErrNoRows) && id.AltEmail != "" && id.AltEmail != id.Email {
			// D6: an account made from the old, untrusted attribute is found, never created.
			local, err = q.GetUserByEmail(ctx, id.AltEmail)
		}
		if errors.Is(err, pgx.ErrNoRows) {
			// D3: a new person.
			if cfg.Provider == "google" && len(cfg.AllowedDomains) == 0 {
				return membershipRequired() // D7: empty list, members only
			}
			// ⛔ ADMISSION IS WHAT LAPSES, NOT ACCESS. A deployment past its licence keeps every person it
			// already has and stops minting accounts for identities it has never seen.
			if !s.mayOnboard() {
				return apierr.New(403, "edition_required",
					"This deployment's licence does not cover adding new people through SSO. Existing "+
						"sign-ins are unaffected, install a licence, or have an administrator invite "+
						"this person.")
			}
			created, e := q.CreateUser(ctx, sqlc.CreateUserParams{Email: id.Email, Name: id.Name, PasswordHash: nil})
			if e != nil {
				return e
			}
			if e := q.MarkEmailVerified(ctx, created.ID); e != nil { // the provider verified it
				return e
			}
			if e := q.InsertSSOProviderIdentity(ctx, sqlc.InsertSSOProviderIdentityParams{OrgID: orgID, Provider: cfg.Provider, Issuer: id.Issuer, Subject: id.Subject, UserID: created.ID}); e != nil {
				return e
			}
			userID, epoch = created.ID, created.AppAuthEpoch
			// JIT membership, only for the account this sign-in created.
			return s.ensureMembership(ctx, q, orgID, userID, "sso_login", id)
		}
		if err != nil {
			return err
		}

		// D4: an account with this email exists and this identity is not bound to it.
		if !local.EmailVerifiedAt.Valid {
			return apierr.New(409, "unverified_local_exists",
				"an account with this email exists and its email is not verified; sign in, verify it, then link company sign-in")
		}
		if _, e := q.GetMembership(ctx, sqlc.GetMembershipParams{OrgID: orgID, UserID: local.ID}); e != nil {
			if errors.Is(e, pgx.ErrNoRows) {
				return membershipRequired()
			}
			return e
		}
		ok, e := attachable(ctx, q, orgID, local)
		if e != nil {
			return e
		}
		if !ok {
			return linkRequired()
		}
		if local.Status != "active" {
			refused = local.ID
			return accountDeactivated()
		}
		if e := q.InsertSSOProviderIdentity(ctx, sqlc.InsertSSOProviderIdentityParams{OrgID: orgID, Provider: cfg.Provider, Issuer: id.Issuer, Subject: id.Subject, UserID: local.ID}); e != nil {
			return e
		}
		if e := q.DeleteSSOLegacyAttachCandidate(ctx, local.ID); e != nil {
			return e
		}
		uid := local.ID
		if e := audit(ctx, q, orgID, &uid, "sso.identity_attached", "sso_config", cfg.Provider,
			map[string]any{"provider": cfg.Provider, "idp_subject": id.Subject}); e != nil {
			return e
		}
		userID, epoch = local.ID, local.AppAuthEpoch
		return nil
	})
	if err != nil {
		if refused != uuid.Nil {
			// D10: recorded like the password refusal. Best effort; it never changes the answer.
			if _, e := accountaudit.SignInFailed(ctx, s.q, refused, accountaudit.ReasonAccountDeactivated); e != nil && s.logger != nil {
				s.logger.Warn("sign_in_failure_audit_failed", slog.String("user_id", refused.String()), slog.String("error", e.Error()))
			}
		}
		return LoginResult{}, err
	}
	return LoginResult{UserID: userID, AppAuthEpoch: epoch, MFAVerifiedAt: id.MFAVerifiedAt}, nil
}

// attachable is SSO-SEC-1 D4: the only accounts a first sign-in may be attached to by email. The caller
// has checked the verified email and the membership in this organization.
//
// An account recorded before the upgrade with no password, that still has no password and no other
// identity, was made by a provider sign-in and can be used only through one. When it belongs to this
// organization alone and is not a deployment administrator it holds nothing this organization's SSO
// configuration could not already reach.
func attachable(ctx context.Context, q *sqlc.Queries, orgID uuid.UUID, account sqlc.User) (bool, error) {
	if account.PasswordHash != nil || account.CpAdmin {
		return false, nil
	}
	recorded, err := q.IsSSOLegacyAttachCandidate(ctx, account.ID)
	if err != nil || !recorded {
		return false, err
	}
	other, err := q.UserHasSSOIdentity(ctx, account.ID)
	if err != nil || other {
		return false, err
	}
	memberships, err := q.ListMembershipsByUser(ctx, account.ID)
	if err != nil {
		return false, err
	}
	return len(memberships) == 1 && memberships[0].OrgID == orgID, nil
}

// linkIdentity binds the provider identity to the signed-in actor (SSO-SEC-1 D5).
func (s *Service) linkIdentity(ctx context.Context, cfg Config, id Identity, actor uuid.UUID) error {
	id.Email = normalizeEmail(id.Email)
	id.AltEmail = normalizeEmail(id.AltEmail)
	if err := admitIdentity(cfg, id); err != nil {
		return err
	}
	return s.withTx(ctx, func(q *sqlc.Queries) error {
		// Recheck the actor after the external round trip.
		account, err := q.GetUserByID(ctx, actor)
		if err != nil || account.Status != "active" {
			return apierr.New(403, "forbidden", "your account can no longer complete this operation")
		}
		if _, err = q.GetMembership(ctx, sqlc.GetMembershipParams{OrgID: cfg.OrgID, UserID: actor}); err != nil {
			return apierr.New(403, "forbidden", "organization membership is required")
		}
		email := normalizeEmail(account.Email)
		if !account.EmailVerifiedAt.Valid || (email != id.Email && (id.AltEmail == "" || email != id.AltEmail)) {
			return apierr.New(409, "sso_link_required", "the provider identity must match your verified account email to link")
		}
		key := sqlc.GetSSOProviderIdentityParams{OrgID: cfg.OrgID, Provider: cfg.Provider, Issuer: id.Issuer, Subject: id.Subject}
		existing, err := q.GetSSOProviderIdentity(ctx, key)
		if err == nil && existing != actor {
			return apierr.New(409, "sso_link_required", "identity is already linked to another account")
		}
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if errors.Is(err, pgx.ErrNoRows) {
			// Linking again replaces the person's earlier identity for this provider.
			if err = q.DeleteSSOProviderIdentityForUser(ctx, sqlc.DeleteSSOProviderIdentityForUserParams{OrgID: cfg.OrgID, Provider: cfg.Provider, UserID: actor}); err != nil {
				return err
			}
			if err = q.InsertSSOProviderIdentity(ctx, sqlc.InsertSSOProviderIdentityParams{OrgID: cfg.OrgID, Provider: cfg.Provider, Issuer: id.Issuer, Subject: id.Subject, UserID: actor}); err != nil {
				return err
			}
		}
		if err = q.DeleteSSOLegacyAttachCandidate(ctx, actor); err != nil {
			return err
		}
		return audit(ctx, q, cfg.OrgID, &actor, "sso.identity_linked", "sso_config", cfg.Provider,
			map[string]any{"provider": cfg.Provider, "idp_subject": id.Subject})
	})
}

// ProviderLink is one enabled provider of an organization and whether a person has linked it.
type ProviderLink struct {
	Provider string
	Linked   bool
}

// ProviderLinks lists the organization's enabled providers for a member (SSO-SEC-1 D5).
func (s *Service) ProviderLinks(ctx context.Context, orgID, userID uuid.UUID) ([]ProviderLink, error) {
	providers, err := s.q.ListEnabledSSOProviders(ctx, orgID)
	if err != nil {
		return nil, err
	}
	linked, err := s.q.ListSSOProviderLinks(ctx, sqlc.ListSSOProviderLinksParams{OrgID: orgID, UserID: userID})
	if err != nil {
		return nil, err
	}
	out := make([]ProviderLink, 0, len(providers))
	for _, p := range providers {
		out = append(out, ProviderLink{Provider: p, Linked: slices.Contains(linked, p)})
	}
	return out, nil
}

func normalizeEmail(email string) string { return strings.ToLower(strings.TrimSpace(email)) }

// ensureMembership adds a member-role membership if absent, auditing the JIT join
// (with the IdP subject) only when it actually creates one — no audit spam on
// repeat logins. Role is always member (least privilege; group mapping is a
// separate future story).
func (s *Service) ensureMembership(ctx context.Context, q *sqlc.Queries, orgID, userID uuid.UUID, via string, id Identity) error {
	// ⛔ RBAC-0 D1: INSERT IF ABSENT, never upsert. A revoked membership is invisible to GetMembership, so
	// the old upsert rewrote a revoked OWNER's role to member on their next SSO login (and still did not
	// restore access). A login can add a person to the org; it can never change who they already are.
	if _, err := q.InsertMembershipIfAbsent(ctx, sqlc.InsertMembershipIfAbsentParams{OrgID: orgID, UserID: userID, Role: rbac.RoleMember}); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil // already a member (active or revoked): nothing to do
		}
		return err
	}
	// A JIT join makes any pending invite for this (org, email) moot.
	if err := q.SupersedePendingInvites(ctx, sqlc.SupersedePendingInvitesParams{OrgID: orgID, Email: id.Email}); err != nil {
		return err
	}
	uid := userID
	return audit(ctx, q, orgID, &uid, "member.jit_joined", "membership", userID.String(),
		map[string]any{"via": via, "provider": id.Provider, "idp_subject": id.Subject})
}

func (s *Service) withTx(ctx context.Context, fn func(*sqlc.Queries) error) error {
	if s.pool == nil {
		return fn(s.q)
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	if err := fn(sqlc.New(tx)); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
