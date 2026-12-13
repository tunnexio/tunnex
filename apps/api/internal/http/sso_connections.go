package http

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/google/uuid"
	"github.com/tunnexio/tunnex/apps/api/db/sqlc"
	"github.com/tunnexio/tunnex/apps/api/internal/accountaudit"
	"github.com/tunnexio/tunnex/apps/api/internal/api"
	"github.com/tunnexio/tunnex/apps/api/internal/apierr"
	"github.com/tunnexio/tunnex/apps/api/internal/authctx"
	"github.com/tunnexio/tunnex/apps/api/internal/rbac"
	"github.com/tunnexio/tunnex/apps/api/internal/session"
	"github.com/tunnexio/tunnex/apps/api/internal/sso"
	"net/http"
	"net/url"
)

func (s apiServer) connectionService() (*sso.Service, error) {
	a, ok := s.sso.(*ssoAdapter)
	if !ok {
		return nil, editionRequired()
	}
	return a.svc, nil
}
func (s apiServer) connectionView(c sqlc.SsoConnection) api.SsoConnection {
	return s.connectionViewContext(context.Background(), c)
}
func (s apiServer) connectionViewContext(ctx context.Context, c sqlc.SsoConnection) api.SsoConnection {
	v := api.SsoConnection{Id: c.ID, OrgId: c.OrgID, Name: c.Name, Provider: api.SsoConnectionProvider(c.Provider), IssuerUrl: c.IssuerUrl, ClientId: c.ClientID, Enabled: c.Enabled, Revision: c.Revision, Verified: c.TestedRevision != nil && *c.TestedRevision == c.Revision, UpdatedAt: c.UpdatedAt, CallbackUrl: s.publicURL(ctx) + "/api/v1/auth/sso-connections/callback", LoginUrl: s.publicURL(ctx) + "/login?connection=" + c.ID.String()}
	if c.TestedAt.Valid {
		v.TestedAt = &c.TestedAt.Time
	}
	return v
}
func (s apiServer) ListSsoConnections(ctx context.Context, req api.ListSsoConnectionsRequestObject) (api.ListSsoConnectionsResponseObject, error) {
	if _, e := authorize(ctx, req.OrgId, rbac.PermOrgView); e != nil {
		return nil, e
	}
	// SSO-UX-1 D21: listing is not licence-gated, so that what exists can be shown and turned off.
	svc, e := s.connectionService()
	if e != nil {
		return nil, e
	}
	rows, e := svc.ListConnections(ctx, req.OrgId)
	if e != nil {
		return nil, e
	}
	items := []api.SsoConnection{}
	for _, c := range rows {
		items = append(items, s.connectionViewContext(ctx, c))
	}
	return api.ListSsoConnections200JSONResponse{Items: items}, nil
}
func (s apiServer) SaveSsoConnection(ctx context.Context, req api.SaveSsoConnectionRequestObject) (api.SaveSsoConnectionResponseObject, error) {
	if _, e := authorize(ctx, req.OrgId, rbac.PermOrgUpdate); e != nil {
		return nil, e
	}
	if e := s.requireSSOAdmin(); e != nil {
		return nil, e
	}
	svc, e := s.connectionService()
	if e != nil {
		return nil, e
	}
	if req.Body == nil {
		return nil, apierr.BadRequest("invalid_request", "request body required")
	}
	p, _ := authctx.PrincipalFrom(ctx)
	c, e := svc.SaveConnection(ctx, p.UserID, req.OrgId, req.ConnectionId, sso.ConnectionInput{Name: req.Body.Name, Provider: string(req.Body.Provider), Issuer: req.Body.IssuerUrl, ClientID: req.Body.ClientId, Secret: req.Body.ClientSecret})
	if e != nil {
		return nil, e
	}
	return api.SaveSsoConnection200JSONResponse(s.connectionViewContext(ctx, c)), nil
}

// GetSsoConnectionUsage implements GET …/sso-connections/{connectionId}/usage (SSO-UX-1 D16): who signs
// in through a connection, for the confirmation of removing it. Permission of saving one.
func (s apiServer) GetSsoConnectionUsage(ctx context.Context, req api.GetSsoConnectionUsageRequestObject) (api.GetSsoConnectionUsageResponseObject, error) {
	if _, e := authorize(ctx, req.OrgId, rbac.PermOrgUpdate); e != nil {
		return nil, e
	}
	// SSO-UX-1 D21: not licence-gated; it is the confirmation of a removal, which is not either.
	svc, e := s.connectionService()
	if e != nil {
		return nil, e
	}
	usage, e := svc.ConnectionUsage(ctx, req.OrgId, req.ConnectionId)
	if e != nil {
		return nil, e
	}
	return api.GetSsoConnectionUsage200JSONResponse{LinkedPeople: usage.LinkedPeople, WithoutPassword: usage.WithoutPassword}, nil
}

// RemoveSsoConnection implements DELETE …/sso-connections/{connectionId} (SSO-UX-1 D16), with the
// permission of the PUT beside it. The service refuses a connection that is enabled or that
// directory sync is bound to.
func (s apiServer) RemoveSsoConnection(ctx context.Context, req api.RemoveSsoConnectionRequestObject) (api.RemoveSsoConnectionResponseObject, error) {
	if _, e := authorize(ctx, req.OrgId, rbac.PermOrgUpdate); e != nil {
		return nil, e
	}
	// ⛔ NOT LICENCE-GATED (SSO-UX-1 D21): removing reduces who can sign in.
	svc, e := s.connectionService()
	if e != nil {
		return nil, e
	}
	p, _ := authctx.PrincipalFrom(ctx)
	if e = svc.RemoveConnection(ctx, p.UserID, req.OrgId, req.ConnectionId); e != nil {
		return nil, e
	}
	return api.RemoveSsoConnection204Response{}, nil
}

func (s apiServer) ActivateSsoConnection(ctx context.Context, req api.ActivateSsoConnectionRequestObject) (api.ActivateSsoConnectionResponseObject, error) {
	if _, e := authorize(ctx, req.OrgId, rbac.PermOrgUpdate); e != nil {
		return nil, e
	}
	svc, e := s.connectionService()
	if e != nil {
		return nil, e
	}
	if req.Body == nil {
		return nil, apierr.BadRequest("invalid_request", "request body required")
	}
	// SSO-UX-1 D21: turning a connection ON is licence-gated, turning it OFF is not. This call carries
	// the revision and the switch and nothing else, so a disable cannot change anything besides.
	if req.Body.Enabled {
		if e := s.requireSSOAdmin(); e != nil {
			return nil, e
		}
	}
	p, _ := authctx.PrincipalFrom(ctx)
	c, e := svc.ActivateConnection(ctx, p.UserID, req.OrgId, req.ConnectionId, req.Body.Revision, req.Body.Enabled)
	if e != nil {
		return nil, e
	}
	return api.ActivateSsoConnection200JSONResponse(s.connectionViewContext(ctx, c)), nil
}
func (s apiServer) TestSsoConnection(ctx context.Context, req api.TestSsoConnectionRequestObject) (api.TestSsoConnectionResponseObject, error) {
	if _, e := authorize(ctx, req.OrgId, rbac.PermOrgUpdate); e != nil {
		return nil, e
	}
	if e := s.requireSSOAdmin(); e != nil {
		return nil, e
	}
	svc, e := s.connectionService()
	if e != nil {
		return nil, e
	}
	if e = requireSSOCallbackTransport(ctx, s.publicURL(ctx)); e != nil {
		return nil, e
	}
	if req.Body == nil {
		return nil, apierr.BadRequest("invalid_request", "request body required")
	}
	p, _ := authctx.PrincipalFrom(ctx)
	if p.AuthMethod != authctx.AuthSSO && p.AuthMethod != authctx.AuthLocalPassword {
		return nil, apierr.New(403, "forbidden", "use an authenticated browser session to test SSO")
	}
	binding, e := sso.RandomToken()
	if e != nil {
		return nil, e
	}
	redirect, e := svc.StartConnection(ctx, req.OrgId, req.ConnectionId, p.UserID, true, req.Body.LinkAccount, binding)
	if e != nil {
		return nil, e
	}
	return connectionStartResponse{redirect: redirect, binding: binding, secure: requestCookieSecure(ctx, s.cookieSecure), cookieName: sessionCookieName(ctx), flowCookieName: connectionFlowCookieName(ctx)}, nil
}
func (s apiServer) StartSsoConnection(ctx context.Context, req api.StartSsoConnectionRequestObject) (api.StartSsoConnectionResponseObject, error) {
	svc, e := s.connectionService()
	if e != nil {
		return nil, e
	}
	if e = requireSSOCallbackTransport(ctx, s.publicURL(ctx)); e != nil {
		return nil, e
	}
	binding, e := sso.RandomToken()
	if e != nil {
		return nil, e
	}
	next := ""
	if req.Params.Next != nil {
		next = *req.Params.Next
	}
	redirect, e := svc.StartConnectionWithReturn(ctx, uuid.Nil, req.ConnectionId, uuid.Nil, false, false, binding, next)
	if e != nil {
		return nil, e
	}
	return connectionStartResponse{redirect: redirect, binding: binding, secure: requestCookieSecure(ctx, s.cookieSecure), cookieName: sessionCookieName(ctx), flowCookieName: connectionFlowCookieName(ctx)}, nil
}

type connectionCallbackResponse struct {
	location                   string
	sess                       session.Session
	login, secure              bool
	cookieName, flowCookieName string
}

func (r connectionCallbackResponse) VisitSsoConnectionCallbackResponse(w http.ResponseWriter) error {
	setNamedConnectionFlowCookie(w, r.flowCookieName, "", r.secure, -1)
	if r.login {
		session.SetNamedCookie(w, r.sess, r.cookieName, r.secure)
	}
	w.Header().Set("Location", r.location)
	w.WriteHeader(302)
	return nil
}
func (s apiServer) SsoConnectionCallback(ctx context.Context, req api.SsoConnectionCallbackRequestObject) (api.SsoConnectionCallbackResponseObject, error) {
	svc, e := s.connectionService()
	if e != nil {
		return nil, e
	}
	p, _ := authctx.PrincipalFrom(ctx)
	actor := uuid.Nil
	if p != nil && (p.AuthMethod == authctx.AuthSSO || p.AuthMethod == authctx.AuthLocalPassword) {
		actor = p.UserID
	}
	// SSO-UX-1 D11: as the Google and Microsoft callback. The provider's `error` means no sign-in; a
	// code sent with it is not exchanged, and the flow is still used up.
	providerError := providerCallbackError(req.Params.Error)
	code := ""
	if req.Params.Code != nil && providerError == "" {
		code = *req.Params.Code
	}
	binding := connectionFlowBinding(ctx, req.Params.TnxOidcFlow)
	result, e := svc.CompleteConnection(accountAuditContext(ctx), code, req.Params.State, binding, actor)
	e = providerRefusal(ctx, "connection", providerError, req.Params.ErrorDescription, e)
	return s.completeSSOConnectionResponse(ctx, result, e)
}

func (s apiServer) completeSSOConnectionResponse(ctx context.Context, result sso.ConnectionResult, e error) (api.SsoConnectionCallbackResponseObject, error) {
	portalURL := s.ssoCallbackPortalURL(ctx, result.PortalURL)
	if result.Test || result.Link {
		status := "verified"
		if result.Link {
			status = "linked"
		}
		if e != nil {
			status = connectionErrorCode(e)
		}
		query := url.Values{"section": {"authentication"}, "sso_test": {status}, "sso_org": {result.OrgID.String()}, "sso_connection": {result.ConnectionID.String()}}
		return connectionCallbackResponse{location: portalURL + "/settings?" + query.Encode(), secure: requestCookieSecure(ctx, s.cookieSecure), cookieName: sessionCookieName(ctx), flowCookieName: connectionFlowCookieName(ctx)}, nil
	}
	if e != nil {
		return connectionCallbackResponse{location: connectionFailureReturnURL(portalURL, result.ConnectionID, result.Next, e), secure: requestCookieSecure(ctx, s.cookieSecure), cookieName: sessionCookieName(ctx), flowCookieName: connectionFlowCookieName(ctx)}, nil
	}
	// SSO-UX-1 D18, as the Google and Microsoft callback: a verified sign-in that cannot be finished
	// returns to the sign-in page with sso_unavailable and the connection, and the cause is logged.
	// No session exists at any of these points and no session cookie is set.
	unavailable := func(step string, cause error) (api.SsoConnectionCallbackResponseObject, error) {
		logSSOUnavailable(ctx, "connection", step, result.UserID, cause)
		refusal := apierr.New(http.StatusServiceUnavailable, "sso_unavailable", "company sign-in is not available right now")
		return connectionCallbackResponse{location: connectionFailureReturnURL(portalURL, result.ConnectionID, result.Next, refusal), secure: requestCookieSecure(ctx, s.cookieSecure), cookieName: sessionCookieName(ctx), flowCookieName: connectionFlowCookieName(ctx)}, nil
	}
	if result.AppAuthEpoch <= 0 {
		return unavailable("authority", errors.New("sign-in authority unavailable"))
	}
	if e = s.auditSignIn(ctx, result.UserID, accountaudit.MethodSSO); e != nil {
		return unavailable("audit", e)
	}
	if s.sessions == nil {
		return unavailable("session", errors.New("session store unavailable"))
	}
	var sess session.Session
	if result.MFAVerifiedAt.IsZero() {
		sess, e = s.sessions.CreateWithAuthority(ctx, result.UserID, authctx.AuthSSO, result.AppAuthEpoch)
	} else {
		sess, e = s.sessions.CreateWithMFAAuthority(ctx, result.UserID, authctx.AuthSSO, result.AppAuthEpoch, result.MFAVerifiedAt, "sso_mfa")
	}
	if e != nil {
		return unavailable("session", e)
	}
	return connectionCallbackResponse{location: ssoSuccessURL(portalURL, result.Next), sess: sess, login: true, secure: requestCookieSecure(ctx, s.cookieSecure), cookieName: sessionCookieName(ctx), flowCookieName: connectionFlowCookieName(ctx)}, nil
}

func setConnectionFlowCookie(w http.ResponseWriter, value string, secure bool, maxAge int) {
	setNamedConnectionFlowCookie(w, "", value, secure, maxAge)
}

func setNamedConnectionFlowCookie(w http.ResponseWriter, name, value string, secure bool, maxAge int) {
	if name == "" {
		name = "tnx_oidc_flow"
	}
	path := "/api/v1/auth/sso-connections"
	if name == "__Host-tnx_oidc_flow" {
		path = "/"
	}
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: path, HttpOnly: true, Secure: secure, SameSite: http.SameSiteLaxMode, MaxAge: maxAge})
}

type connectionStartResponse struct {
	redirect, binding          string
	secure                     bool
	cookieName, flowCookieName string
}

func (r connectionStartResponse) write(w http.ResponseWriter) error {
	setNamedConnectionFlowCookie(w, r.flowCookieName, r.binding, r.secure, 600)
	w.Header().Set("Content-Type", "application/json")
	return json.NewEncoder(w).Encode(api.SsoRedirect{RedirectUrl: r.redirect})
}
func (r connectionStartResponse) VisitStartSsoConnectionResponse(w http.ResponseWriter) error {
	return r.write(w)
}
func (r connectionStartResponse) VisitTestSsoConnectionResponse(w http.ResponseWriter) error {
	return r.write(w)
}
func (r connectionStartResponse) VisitLinkSsoConnectionResponse(w http.ResponseWriter) error {
	return r.write(w)
}
func connectionErrorCode(err error) string {
	var e *apierr.Error
	if errors.As(err, &e) {
		switch e.Code {
		case "directory_membership_required", "directory_identity_conflict", "invalid_state", "sso_test_stale", "sso_discovery_failed", "sso_verification_failed", "sso_link_required", "sso_consent_denied", "forbidden", "account_deactivated",
			// SSO-UX-1 D11. The provider's refusal and an unverified email are decided before any
			// account is looked up. sso_not_configured is a connection that is gone or disabled.
			// edition_required is the answer to a person with no account when the licence has lapsed;
			// sso_link_required already told an existing account apart from that, so nothing new is said.
			"sso_provider_refused", "idp_email_unverified", "sso_not_configured", "edition_required",
			"sso_unavailable": // SSO-UX-1 D18: the session could not be made after a verified sign-in
			return e.Code
		}
	}
	return "sso_failed"
}
func (s apiServer) ListAvailableSsoConnections(ctx context.Context, req api.ListAvailableSsoConnectionsRequestObject) (api.ListAvailableSsoConnectionsResponseObject, error) {
	if _, e := authorize(ctx, req.OrgId, rbac.PermOrgView); e != nil {
		return nil, e
	}
	svc, e := s.connectionService()
	if e != nil {
		return nil, e
	}
	rows, e := svc.ListConnections(ctx, req.OrgId)
	if e != nil {
		return nil, e
	}
	items := []api.SsoConnection{}
	for _, c := range rows {
		if c.Enabled {
			items = append(items, s.connectionViewContext(ctx, c))
		}
	}
	return api.ListAvailableSsoConnections200JSONResponse{Items: items}, nil
}
func (s apiServer) LinkSsoConnection(ctx context.Context, req api.LinkSsoConnectionRequestObject) (api.LinkSsoConnectionResponseObject, error) {
	p, e := requireVerifiedSessionUser(ctx)
	if e != nil {
		return nil, e
	}
	if _, e = authorize(ctx, req.OrgId, rbac.PermOrgView); e != nil {
		return nil, e
	}
	svc, e := s.connectionService()
	if e != nil {
		return nil, e
	}
	if e = requireSSOCallbackTransport(ctx, s.publicURL(ctx)); e != nil {
		return nil, e
	}
	binding, e := sso.RandomToken()
	if e != nil {
		return nil, e
	}
	redirect, e := svc.StartConnection(ctx, req.OrgId, req.ConnectionId, p.UserID, false, true, binding)
	if e != nil {
		return nil, e
	}
	return connectionStartResponse{redirect: redirect, binding: binding, secure: requestCookieSecure(ctx, s.cookieSecure), cookieName: sessionCookieName(ctx), flowCookieName: connectionFlowCookieName(ctx)}, nil
}

func connectionLoginFailureURL(base string, id uuid.UUID, err error) string {
	query := url.Values{"sso_error": {connectionErrorCode(err)}}
	if id != uuid.Nil {
		query.Set("connection", id.String())
	}
	return base + "/login?" + query.Encode()
}

func connectionFailureReturnURL(base string, id uuid.UUID, next string, e error) string {
	raw := connectionLoginFailureURL(base, id, e)
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	safe, err := sso.SafeInternalReturn(next)
	if err == nil && safe != "" {
		q := u.Query()
		q.Set("next", safe)
		u.RawQuery = q.Encode()
	}
	return u.String()
}
