package http

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/tunnexio/tunnex/apps/api/internal/sso"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/go-chi/chi/v5/middleware"
	"github.com/google/uuid"

	"github.com/tunnexio/tunnex/apps/api/internal/accountaudit"
	"github.com/tunnexio/tunnex/apps/api/internal/api"
	"github.com/tunnexio/tunnex/apps/api/internal/apierr"
	"github.com/tunnexio/tunnex/apps/api/internal/authctx"
	"github.com/tunnexio/tunnex/apps/api/internal/licence"
	applog "github.com/tunnexio/tunnex/apps/api/internal/log"
	"github.com/tunnexio/tunnex/apps/api/internal/rbac"
	"github.com/tunnexio/tunnex/apps/api/internal/session"
)

// ssoPort is the enterprise SSO capability. It is nil in the open build, so the
// handlers return a clean edition_required envelope — same shape as the org cap.
//
// SSO-SEC-1 D8: there is ONE start and ONE callback, and both carry the browser binding. A second,
// unbound pair would be a way around it.
type ssoPort interface {
	StartLogin(ctx context.Context, orgSlug, provider, next, browserBinding string) (redirectURL string, err error)
	StartLink(ctx context.Context, orgID uuid.UUID, provider string, actor uuid.UUID, browserBinding string) (redirectURL string, err error)
	// StartTest starts a test sign-in for the signed-in administrator (SSO-UX-1 D15).
	StartTest(ctx context.Context, orgID uuid.UUID, provider string, actor uuid.UUID, browserBinding string) (redirectURL string, err error)
	// DisableConfig turns a provider's sign-in off and changes nothing else (SSO-UX-1 D21).
	DisableConfig(ctx context.Context, actor, orgID uuid.UUID, provider string) error
	// RemoveConfig deletes a disabled provider configuration and its secret (SSO-UX-1 D16).
	RemoveConfig(ctx context.Context, actor, orgID uuid.UUID, provider string) error
	HandleCallback(ctx context.Context, provider, code, state, browserBinding string, actor uuid.UUID) (sso.LoginResult, error)
	ProviderLinks(ctx context.Context, orgID, userID uuid.UUID) ([]sso.ProviderLink, error)
	SetConfig(ctx context.Context, actor, orgID uuid.UUID, provider, clientID, clientSecret, tenantID string, enabled bool, allowedDomains []string) error
	ViewConfig(ctx context.Context, orgID uuid.UUID, provider string) (SSOConfigView, error)
}

// SSOConfigView is the non-secret projection returned by the read endpoint. It
// carries the keyed fingerprint but NEVER the client secret (sealed or plain).
type SSOConfigView struct {
	Provider          string
	ClientID          string
	TenantID          string
	SecretFingerprint string
	Enabled           bool
	AllowedDomains    []string
	UpdatedAt         time.Time
}

func editionRequired() error {
	return apierr.New(http.StatusForbidden, "edition_required", "SSO is a Tunnex Enterprise feature")
}

// ⛔ THE SSO GATE (S12.1 slice 8) — AND IT IS DELIBERATELY ONLY HALF OF SSO.
//
// It guards CONFIGURING SSO and CLAIMING A DOMAIN — the additive, administrative half. It does NOT guard
// StartSsoLogin or SsoCallback, and that asymmetry is the whole ruling:
//
//	> ⛔ A LICENCE STATE MUST NEVER LOCK A HUMAN OUT OF THE PRODUCT.
//
// Gating the LOGIN path would mean an org whose only identity source is Google or Entra loses access to
// its own console 90 days after an expiry — including access to the screen where the licence is renewed.
// The refusal would delete the remedy along with the capability, and a customer who forgot to renew would
// need support to get back in. That is the same shape as the IdP-sync ruling one section over: a licence
// may stop GRANTING, it must never stop what people already depend on.
//
// ⚠ AND IT STILL ENFORCES, which is the part that is easy to doubt. A deployment with no licence cannot
// configure SSO AT ALL, so there is no config for the login path to use and no one to log in — enforcement
// is complete for every new deployment. What survives an expiry is only what was already paid for and set
// up, which is the create-time rule this whole model rests on.
//
// ⚠ SURFACED AS A FORK, NOT SETTLED: the alternative reading of "gated capabilities stop" is that SSO
// login stops too, at the cost of the lockout above. Recorded here so the choice is visible at the seam.
//
// ⭐ SSO-UX-1 D21, THE SAME RULE APPLIED TO TURNING THINGS OFF. The gate is on what ADDS: saving or
// changing a configuration or a connection, enabling, testing, claiming a domain. It is not on what
// REDUCES: reading what exists, disabling, removing. A deployment whose licence lapsed must be able to
// see its sign-in settings and shut them, or the lapse would freeze open the very thing it stopped
// paying for.
func (s apiServer) requireSSOAdmin() error {
	if s.licence.Has(licence.FeatSSO, time.Now()) {
		return nil
	}
	return apierr.New(http.StatusForbidden, "edition_required",
		"SSO is a paid Tunnex capability. Existing sign-ins are unaffected; install a licence to "+
			"configure it.")
}

// StartSsoLogin implements GET /api/v1/auth/sso/{provider}/start.
func (s apiServer) StartSsoLogin(ctx context.Context, req api.StartSsoLoginRequestObject) (api.StartSsoLoginResponseObject, error) {
	if s.sso == nil {
		return nil, editionRequired()
	}
	if err := requireSSOCallbackTransport(ctx, s.publicURL(ctx)); err != nil {
		return nil, err
	}
	// The slug is OPTIONAL now — omitted (or whitespace) means "derive the tenant", which the
	// port fails closed on rather than guessing. Trimmed here so " " is the same request as none.
	org := ""
	if req.Params.Org != nil {
		org = strings.TrimSpace(*req.Params.Org)
	}
	next := ""
	if req.Params.Next != nil {
		next = *req.Params.Next
	}
	next, e := sso.SafeInternalReturn(next)
	if e != nil {
		return nil, e
	}
	binding, err := sso.RandomToken()
	if err != nil {
		return nil, err
	}
	redirect, err := s.sso.StartLogin(ctx, org, string(req.Provider), next, binding)
	if err != nil {
		return nil, err
	}
	return ssoStartResponse{redirect: redirect, binding: binding, secure: requestCookieSecure(ctx, s.cookieSecure), flowCookieName: ssoFlowCookieName(ctx), requestID: middleware.GetReqID(ctx)}, nil
}

// ssoStartResponse returns the provider redirect and sets the browser binding cookie (SSO-SEC-1 D8).
type ssoStartResponse struct {
	redirect, binding, flowCookieName, requestID string
	secure                                       bool
}

func (r ssoStartResponse) write(w http.ResponseWriter) error {
	setSSOFlowCookie(w, r.flowCookieName, r.binding, r.secure, 600)
	if r.requestID != "" {
		w.Header().Set("X-Request-Id", r.requestID)
	}
	w.Header().Set("Content-Type", "application/json")
	return json.NewEncoder(w).Encode(api.SsoRedirect{RedirectUrl: r.redirect})
}
func (r ssoStartResponse) VisitStartSsoLoginResponse(w http.ResponseWriter) error { return r.write(w) }
func (r ssoStartResponse) VisitLinkSsoProviderResponse(w http.ResponseWriter) error {
	return r.write(w)
}
func (r ssoStartResponse) VisitTestSsoProviderResponse(w http.ResponseWriter) error {
	return r.write(w)
}

// setSSOFlowCookie writes or clears (maxAge < 0) the binding cookie. The __Host- name requires path "/";
// the others are sent only to the Google and Microsoft start and callback paths.
func setSSOFlowCookie(w http.ResponseWriter, name, value string, secure bool, maxAge int) {
	if name == "" {
		name = "tnx_sso_flow"
	}
	path := "/api/v1/auth/sso"
	if name == "__Host-tnx_sso_flow" {
		path = "/"
	}
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: path, HttpOnly: true, Secure: secure, SameSite: http.SameSiteLaxMode, MaxAge: maxAge})
}

// ssoCallbackResponse issues a browser redirect after the IdP round-trip. On
// success it sets the session cookie and lands in the app; on failure it carries
// no cookie and lands on the login page with an error code the SPA renders as
// human-readable guidance (never a raw JSON error envelope — the browser followed
// the IdP redirect here, so a person is looking at this response).
type ssoCallbackResponse struct {
	sess           session.Session
	setCookie      bool
	secure         bool
	cookieName     string
	flowCookieName string
	location       string
}

func (r ssoCallbackResponse) VisitSsoCallbackResponse(w http.ResponseWriter) error {
	setSSOFlowCookie(w, r.flowCookieName, "", r.secure, -1) // the binding is single use
	if r.setCookie {
		session.SetNamedCookie(w, r.sess, r.cookieName, r.secure)
	}
	w.Header().Set("Location", r.location)
	w.WriteHeader(http.StatusFound)
	return nil
}

// SsoCallback implements GET /api/v1/auth/sso/{provider}/callback.
func (s apiServer) SsoCallback(ctx context.Context, req api.SsoCallbackRequestObject) (api.SsoCallbackResponseObject, error) {
	if s.sso == nil {
		return nil, editionRequired()
	}
	// A link flow (SSO-SEC-1 D5) completes only for the browser session that started it.
	actor := uuid.Nil
	if p, _ := authctx.PrincipalFrom(ctx); p != nil && (p.AuthMethod == authctx.AuthSSO || p.AuthMethod == authctx.AuthLocalPassword) {
		actor = p.UserID
	}
	// SSO-UX-1 D11: a callback that carries the provider's `error` carries no sign-in. Its code, if the
	// provider sent one anyway, is not exchanged; the flow is still taken, so it cannot be used again.
	providerError := providerCallbackError(req.Params.Error)
	code := ""
	if req.Params.Code != nil && providerError == "" {
		code = *req.Params.Code
	}
	result, err := s.sso.HandleCallback(sso.WithProviderError(accountAuditContext(ctx), providerError), string(req.Provider), code, req.Params.State, ssoFlowBinding(ctx), actor)
	err = providerRefusal(ctx, string(req.Provider), providerError, req.Params.ErrorDescription, err)
	next, _ := sso.SafeInternalReturn(result.Next)
	portalURL := s.ssoCallbackPortalURL(ctx, result.PortalURL)
	done := ssoCallbackResponse{secure: requestCookieSecure(ctx, s.cookieSecure), cookieName: sessionCookieName(ctx), flowCookieName: ssoFlowCookieName(ctx)}
	if result.Link || result.Test {
		// Back to Settings with the outcome. No session is made: the person is already signed in.
		// SSO-UX-1 D15: a test ends here too. Its result carries no account, and this branch returns
		// before any session code, so a test cannot sign anybody in or change the session it came with.
		// The address carries the outcome, the organization and the provider, and nothing about the
		// identity the provider returned.
		status := "linked"
		if result.Test {
			status = "verified"
		}
		if err != nil {
			status = ssoLinkErrorCode(err)
		}
		query := url.Values{"section": {"authentication"}, "sso_test": {status}, "sso_org": {result.OrgID.String()}, "sso_provider": {result.Provider}}
		if result.Test {
			// Only a test says which flow it was, so Settings can tell its result from a link's. A link
			// keeps the address it has always had.
			query.Set("sso_flow", "test")
		}
		done.location = portalURL + "/settings?" + query.Encode()
		return done, nil
	}
	if err != nil {
		// Redirect to a human-readable login landing carrying the reject reason,
		// not a raw error body. Reflect only KNOWN reject codes into the URL (never
		// arbitrary error text), falling back to a generic code otherwise.
		done.location = ssoLoginRetryURL(portalURL, next, ssoErrorCode(err))
		return done, nil
	}
	// SSO-UX-1 D18. The provider's answer was verified and the person admitted; what is left is ours.
	// When one of these three steps fails the browser is on the callback address, so it is sent to the
	// sign-in page with sso_unavailable, and the cause is logged. No session exists at any of them:
	// the first two return before one is asked for, and the store creates a session in one transaction
	// or not at all. No cookie is set on this path.
	unavailable := func(step string, cause error) (api.SsoCallbackResponseObject, error) {
		logSSOUnavailable(ctx, string(req.Provider), step, result.UserID, cause)
		done.location = ssoLoginRetryURL(portalURL, next, "sso_unavailable")
		return done, nil
	}
	if result.AppAuthEpoch <= 0 {
		return unavailable("authority", errors.New("sign-in authority unavailable"))
	}
	if err := s.auditSignIn(ctx, result.UserID, accountaudit.MethodSSO); err != nil {
		return unavailable("audit", err)
	}
	if s.sessions == nil {
		return unavailable("session", errors.New("session store unavailable"))
	}
	if result.MFAVerifiedAt.IsZero() {
		done.sess, err = s.sessions.CreateWithAuthority(ctx, result.UserID, authctx.AuthSSO, result.AppAuthEpoch)
	} else {
		done.sess, err = s.sessions.CreateWithMFAAuthority(ctx, result.UserID, authctx.AuthSSO, result.AppAuthEpoch, result.MFAVerifiedAt, "sso_mfa")
	}
	if err != nil {
		return unavailable("session", err)
	}
	done.setCookie = true
	done.location = ssoSuccessURL(portalURL, next)
	return done, nil
}

// Keep the landing on the host that received the callback and its host-only
// session cookie. This value comes only from consumed server-side SSO state;
// older flows and adapters without it retain the configured portal fallback.
func (s apiServer) ssoCallbackPortalURL(ctx context.Context, pinned string) string {
	if pinned != "" {
		return pinned
	}
	return s.publicURL(ctx)
}

// ssoRejectCodes is the allowlist of SSO callback reject reasons the SPA renders
// as guidance. Anything else collapses to "sso_failed" so no arbitrary error
// text is ever reflected into the login URL.
//
// SSO-SEC-1 D9: every code the service refuses a person with is here, and the login page has a sentence
// for each (apps/web/src/pages/Login.tsx). Before, the service said sso_link_required and this list did
// not have it, so the person read the generic failure.
//
// SSO-UX-1 D11 adds the provider's own refusal and the failures that read "Single sign-on failed." for
// want of a code on this list. None of them is decided by whether an account exists: the provider
// refused, the answer could not be verified, or the configuration changed, all before any account is
// looked up.
var ssoRejectCodes = map[string]bool{
	"sso_link_required":       true,
	"sso_membership_required": true,
	"sso_domain_not_allowed":  true,
	"account_deactivated":     true,
	"unverified_local_exists": true,
	"idp_email_unverified":    true,
	"edition_required":        true,
	"invalid_state":           true,
	"sso_consent_denied":      true,
	"sso_provider_refused":    true,
	"sso_verification_failed": true,
	"sso_not_configured":      true,
	"sso_test_stale":          true,
	"sso_discovery_failed":    true,
	// SSO-UX-1 D18: set by the callback itself when the session could not be made after a verified
	// sign-in. Listed so the page has one place that names every code it can be sent.
	"sso_unavailable": true,
}

// logSSOUnavailable records why a verified sign-in could not be finished (SSO-UX-1 D18). The person
// reads "not available right now"; this line is how an operator finds out what was not.
func logSSOUnavailable(ctx context.Context, flow, step string, userID uuid.UUID, cause error) {
	slog.ErrorContext(ctx, "sso_sign_in_unavailable",
		slog.String("flow", flow), slog.String("step", step), slog.String("user_id", userID.String()),
		slog.String("error", applog.SafeText(cause.Error())))
}

// providerCallbackError is the provider's `error` callback parameter, trimmed; empty when there is none.
func providerCallbackError(param *string) string {
	if param == nil {
		return ""
	}
	return strings.TrimSpace(*param)
}

// providerRefusal is SSO-UX-1 D11 for both callbacks. The service answers a browser-bound flow that came
// back without a code with sso_consent_denied. When the provider said why and the reason is not the
// person's own cancellation (`access_denied`), the answer becomes sso_provider_refused: the provider
// would not sign this person in, typically because they are not assigned to the application there.
//
// Only that one answer is replaced. A state that is unknown, used or another browser's stays
// invalid_state whatever `error` says, so the parameter cannot be used to probe a flow.
//
// The Google and Microsoft service decides this itself (sso.WithProviderError), after it has verified
// the state, so that a test sign-in is audited under the code the browser gets; its answer is then
// already sso_provider_refused and only the log line is added here. The connections service still
// answers sso_consent_denied and is mapped here.
//
// What the provider said is written to the server log, bounded and without control characters. It is
// never part of the answer: it can name the person, the tenant and the application.
func providerRefusal(ctx context.Context, flow, providerError string, description *string, err error) error {
	if providerError == "" {
		return err
	}
	var refusal *apierr.Error
	if !errors.As(err, &refusal) || (refusal.Code != "sso_consent_denied" && refusal.Code != "sso_provider_refused") {
		return err
	}
	detail := ""
	if description != nil {
		detail = *description
	}
	slog.WarnContext(ctx, "sso_provider_returned_error",
		slog.String("flow", flow),
		slog.String("error", providerLogText(providerError, 200)),
		slog.String("error_description", providerLogText(detail, 500)))
	if providerError == "access_denied" || refusal.Code == "sso_provider_refused" {
		return err
	}
	return apierr.New(http.StatusForbidden, "sso_provider_refused", "the identity provider refused this sign-in")
}

// providerLogText makes a provider-supplied string safe to log: trimmed, at most limit characters, no
// control characters.
func providerLogText(value string, limit int) string {
	value = strings.TrimSpace(value)
	if runes := []rune(value); len(runes) > limit {
		value = string(runes[:limit])
	}
	return strings.TrimSpace(applog.SafeText(value))
}

func ssoErrorCode(err error) string {
	var ae *apierr.Error
	if errors.As(err, &ae) && ssoRejectCodes[ae.Code] {
		return ae.Code
	}
	return "sso_failed"
}

// ssoLinkErrorCode is the same allowlist for a link flow's return to Settings.
func ssoLinkErrorCode(err error) string {
	var ae *apierr.Error
	if errors.As(err, &ae) {
		switch ae.Code {
		case "sso_link_required", "sso_domain_not_allowed", "idp_email_unverified", "sso_test_stale", "sso_verification_failed", "sso_consent_denied", "forbidden",
			"sso_provider_refused", "sso_not_configured", "sso_discovery_failed": // SSO-UX-1 D11
			return ae.Code
		}
	}
	return "sso_failed"
}

// ListSsoProviderLinks implements GET /api/v1/organizations/{orgId}/sso-links (SSO-SEC-1 D5).
func (s apiServer) ListSsoProviderLinks(ctx context.Context, req api.ListSsoProviderLinksRequestObject) (api.ListSsoProviderLinksResponseObject, error) {
	if _, err := authorize(ctx, req.OrgId, rbac.PermOrgView); err != nil {
		return nil, err
	}
	items := []api.SsoProviderLink{}
	if s.sso == nil {
		// A deployment without SSO has no provider to link. That is the answer, not a refusal.
		return api.ListSsoProviderLinks200JSONResponse{Items: items}, nil
	}
	p, _ := authctx.PrincipalFrom(ctx)
	links, err := s.sso.ProviderLinks(ctx, req.OrgId, p.UserID)
	if err != nil {
		return nil, err
	}
	for _, l := range links {
		items = append(items, api.SsoProviderLink{Provider: l.Provider, Linked: l.Linked})
	}
	return api.ListSsoProviderLinks200JSONResponse{Items: items}, nil
}

// LinkSsoProvider implements POST /api/v1/organizations/{orgId}/sso/{provider}/link (SSO-SEC-1 D5): the
// signed-in member starts a browser-bound flow that binds their own provider identity.
func (s apiServer) LinkSsoProvider(ctx context.Context, req api.LinkSsoProviderRequestObject) (api.LinkSsoProviderResponseObject, error) {
	p, err := requireVerifiedSessionUser(ctx)
	if err != nil {
		return nil, err
	}
	if _, err = authorize(ctx, req.OrgId, rbac.PermOrgView); err != nil {
		return nil, err
	}
	if s.sso == nil {
		return nil, apierr.NotFound("sso_not_configured", "SSO is not configured for this provider")
	}
	if err = requireSSOCallbackTransport(ctx, s.publicURL(ctx)); err != nil {
		return nil, err
	}
	binding, err := sso.RandomToken()
	if err != nil {
		return nil, err
	}
	redirect, err := s.sso.StartLink(ctx, req.OrgId, string(req.Provider), p.UserID, binding)
	if err != nil {
		return nil, err
	}
	return ssoStartResponse{redirect: redirect, binding: binding, secure: requestCookieSecure(ctx, s.cookieSecure), flowCookieName: ssoFlowCookieName(ctx), requestID: middleware.GetReqID(ctx)}, nil
}

// SetSsoConfig implements PUT /api/v1/organizations/{orgId}/sso/{provider}.
// authorize runs FIRST so a sessionless request is 401 before any body check
// (keeps the spec 401-walk honest and doesn't leak route existence); the edition
// gate applies to authenticated callers on the open build.
func (s apiServer) SetSsoConfig(ctx context.Context, req api.SetSsoConfigRequestObject) (api.SetSsoConfigResponseObject, error) {
	if _, err := authorize(ctx, req.OrgId, rbac.PermOrgUpdate); err != nil {
		return nil, err
	}
	if req.Body == nil {
		return nil, apierr.BadRequest("invalid_request", "request body is required")
	}
	if s.sso == nil {
		return nil, editionRequired()
	}
	p, _ := authctx.PrincipalFrom(ctx)
	tenantID := ""
	if req.Body.TenantId != nil {
		tenantID = *req.Body.TenantId
	}
	var allowedDomains []string
	if req.Body.AllowedDomains != nil {
		allowedDomains = *req.Body.AllowedDomains
	}
	if gated := s.requireSSOAdmin(); gated != nil {
		// SSO-UX-1 D21: without the licence a save may do exactly one thing, turn sign-in off.
		// Everything else a save can do grants something, and is refused as before.
		if !s.onlyDisablesSSO(ctx, req, tenantID, allowedDomains) {
			return nil, gated
		}
		if err := s.sso.DisableConfig(ctx, p.UserID, req.OrgId, req.Provider); err != nil {
			return nil, err
		}
		return api.SetSsoConfig204Response{
			Headers: api.SetSsoConfig204ResponseHeaders{XRequestId: middleware.GetReqID(ctx)},
		}, nil
	}
	// SSO-UX-1 D6: no secret in the request means "keep the stored one". The service keeps it, or
	// refuses a first save (sso_secret_required).
	clientSecret := ""
	if req.Body.ClientSecret != nil {
		clientSecret = *req.Body.ClientSecret
	}
	if err := s.sso.SetConfig(ctx, p.UserID, req.OrgId, req.Provider, req.Body.ClientId, clientSecret, tenantID, req.Body.Enabled, allowedDomains); err != nil {
		return nil, err
	}
	return api.SetSsoConfig204Response{
		Headers: api.SetSsoConfig204ResponseHeaders{XRequestId: middleware.GetReqID(ctx)},
	}, nil
}

// GetSsoConfig implements GET /api/v1/organizations/{orgId}/sso/{provider}. It
// returns the NON-SECRET view (keyed fingerprint, never the secret — the field
// doesn't exist in the response type). 401 first (keeps the spec 401-walk
// honest), then the edition gate on the open build (403 edition_required).
func (s apiServer) GetSsoConfig(ctx context.Context, req api.GetSsoConfigRequestObject) (api.GetSsoConfigResponseObject, error) {
	if _, err := authorize(ctx, req.OrgId, rbac.PermOrgView); err != nil {
		return nil, err
	}
	// SSO-UX-1 D21: reading is not licence-gated. With a lapsed licence the console must still be
	// able to show what is configured, or nobody could turn it off.
	if s.sso == nil {
		return nil, editionRequired()
	}
	v, err := s.sso.ViewConfig(ctx, req.OrgId, string(req.Provider))
	if err != nil {
		return nil, err
	}
	body := api.SsoConfigView{
		Provider:          api.SsoConfigViewProvider(v.Provider),
		ClientId:          v.ClientID,
		Enabled:           v.Enabled,
		SecretFingerprint: v.SecretFingerprint,
		UpdatedAt:         v.UpdatedAt,
	}
	if v.TenantID != "" {
		body.TenantId = &v.TenantID
	}
	domains := append([]string{}, v.AllowedDomains...)
	body.AllowedDomains = &domains
	return api.GetSsoConfig200JSONResponse{
		Body:    body,
		Headers: api.GetSsoConfig200ResponseHeaders{XRequestId: middleware.GetReqID(ctx)},
	}, nil
}

// onlyDisablesSSO reports whether a save does nothing but turn a provider's sign-in off (SSO-UX-1 D21):
// `enabled` is false, no secret is sent, and the client ID, the tenant and the allowed domains are the
// ones stored (compared as a save would store them: trimmed, domains normalised). A provider with
// nothing stored has nothing to turn off; saving one, even disabled, is a first save.
//
// It only decides. What is then written is DisableConfig, which cannot write anything but the switch,
// so a difference this comparison missed could still not ride along.
func (s apiServer) onlyDisablesSSO(ctx context.Context, req api.SetSsoConfigRequestObject, tenantID string, allowedDomains []string) bool {
	if req.Body.Enabled || (req.Body.ClientSecret != nil && *req.Body.ClientSecret != "") {
		return false
	}
	stored, err := s.sso.ViewConfig(ctx, req.OrgId, req.Provider)
	if err != nil {
		return false
	}
	domains, err := sso.NormalizeAllowedDomains(req.Provider, allowedDomains)
	if err != nil {
		return false
	}
	sameDomains := func(a, b []string) bool {
		a, b = slices.Clone(a), slices.Clone(b)
		slices.Sort(a)
		slices.Sort(b)
		return slices.Equal(a, b)
	}
	return strings.TrimSpace(req.Body.ClientId) == stored.ClientID &&
		strings.TrimSpace(tenantID) == stored.TenantID &&
		sameDomains(domains, stored.AllowedDomains)
}

// TestSsoProvider below is licence-gated like SetSsoConfig. The administrative handlers sit after
// SetSsoConfig on purpose: the stretch of this file from StartSsoLogin to SetSsoConfig is the sign-in
// path, which is never licence-gated, and a test holds it to that.

// TestSsoProvider implements POST /api/v1/organizations/{orgId}/sso/{provider}/test (SSO-UX-1 D15): an
// administrator starts a browser-bound test of the saved configuration. The permission is the one of
// saving it (org:update), then the gates of saving and the transport check of every sign-in start. The
// flow belongs to this browser session; the callback completes it only for the same session.
func (s apiServer) TestSsoProvider(ctx context.Context, req api.TestSsoProviderRequestObject) (api.TestSsoProviderResponseObject, error) {
	if _, err := authorize(ctx, req.OrgId, rbac.PermOrgUpdate); err != nil {
		return nil, err
	}
	if err := s.requireSSOAdmin(); err != nil {
		return nil, err
	}
	if s.sso == nil {
		return nil, editionRequired()
	}
	if err := requireSSOCallbackTransport(ctx, s.publicURL(ctx)); err != nil {
		return nil, err
	}
	// The callback knows the starting session only for a browser session, so nothing else may start.
	p, _ := authctx.PrincipalFrom(ctx)
	if p.AuthMethod != authctx.AuthSSO && p.AuthMethod != authctx.AuthLocalPassword {
		return nil, apierr.New(403, "forbidden", "use an authenticated browser session to test SSO")
	}
	binding, err := sso.RandomToken()
	if err != nil {
		return nil, err
	}
	redirect, err := s.sso.StartTest(ctx, req.OrgId, string(req.Provider), p.UserID, binding)
	if err != nil {
		return nil, err
	}
	return ssoStartResponse{redirect: redirect, binding: binding, secure: requestCookieSecure(ctx, s.cookieSecure), flowCookieName: ssoFlowCookieName(ctx), requestID: middleware.GetReqID(ctx)}, nil
}

// RemoveSsoConfig implements DELETE /api/v1/organizations/{orgId}/sso/{provider} (SSO-UX-1 D16), with the
// permission of the PUT beside it. The service refuses an enabled configuration.
//
// ⛔ NOT LICENCE-GATED (SSO-UX-1 D21). Removing reduces who can sign in; a licence may stop granting, it
// must never stop that. A deployment without the capability still answers edition_required.
func (s apiServer) RemoveSsoConfig(ctx context.Context, req api.RemoveSsoConfigRequestObject) (api.RemoveSsoConfigResponseObject, error) {
	if _, err := authorize(ctx, req.OrgId, rbac.PermOrgUpdate); err != nil {
		return nil, err
	}
	if s.sso == nil {
		return nil, editionRequired()
	}
	p, _ := authctx.PrincipalFrom(ctx)
	if err := s.sso.RemoveConfig(ctx, p.UserID, req.OrgId, string(req.Provider)); err != nil {
		return nil, err
	}
	return api.RemoveSsoConfig204Response{
		Headers: api.RemoveSsoConfig204ResponseHeaders{XRequestId: middleware.GetReqID(ctx)},
	}, nil
}

func ssoSuccessURL(base, next string) string {
	safe, e := sso.SafeInternalReturn(next)
	if e != nil || safe == "" {
		safe = "/"
	}
	return base + safe
}
func ssoLoginRetryURL(base, next, code string) string {
	q := url.Values{"sso_error": {code}}
	safe, e := sso.SafeInternalReturn(next)
	if e == nil && safe != "" {
		q.Set("next", safe)
	}
	return base + "/login?" + q.Encode()
}
