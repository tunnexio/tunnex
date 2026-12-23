// Package http wires the API's HTTP routes and middleware. Routes are mounted
// from the generated OpenAPI server (internal/api) so the wire contract is the
// spec, not hand-written handlers.
package http

import (
	"context"
	"encoding/json"
	"github.com/tunnexio/tunnex/apps/api/internal/backupcloud"
	"github.com/tunnexio/tunnex/apps/api/internal/serveraccess"
	"github.com/tunnexio/tunnex/apps/api/internal/vault"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/getkin/kin-openapi/openapi3filter"
	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	oapimw "github.com/oapi-codegen/nethttp-middleware"

	"github.com/tunnexio/tunnex/apps/api/db/sqlc"
	"github.com/tunnexio/tunnex/apps/api/internal/agentruntime"
	"github.com/tunnexio/tunnex/apps/api/internal/aigateway"
	"github.com/tunnexio/tunnex/apps/api/internal/alerts"
	"github.com/tunnexio/tunnex/apps/api/internal/api"
	"github.com/tunnexio/tunnex/apps/api/internal/apierr"
	"github.com/tunnexio/tunnex/apps/api/internal/auth"
	"github.com/tunnexio/tunnex/apps/api/internal/authctx"
	"github.com/tunnexio/tunnex/apps/api/internal/beam"
	"github.com/tunnexio/tunnex/apps/api/internal/cliauth"
	"github.com/tunnexio/tunnex/apps/api/internal/connectivity"
	"github.com/tunnexio/tunnex/apps/api/internal/crypto"
	"github.com/tunnexio/tunnex/apps/api/internal/devices"
	"github.com/tunnexio/tunnex/apps/api/internal/fqdnresources"
	"github.com/tunnexio/tunnex/apps/api/internal/hostupgrade"
	"github.com/tunnexio/tunnex/apps/api/internal/invites"
	"github.com/tunnexio/tunnex/apps/api/internal/ipsec"
	"github.com/tunnexio/tunnex/apps/api/internal/k8s"
	"github.com/tunnexio/tunnex/apps/api/internal/licence"
	applog "github.com/tunnexio/tunnex/apps/api/internal/log"
	"github.com/tunnexio/tunnex/apps/api/internal/machineauth"
	"github.com/tunnexio/tunnex/apps/api/internal/mcpdecision"
	"github.com/tunnexio/tunnex/apps/api/internal/mcpoauth"
	"github.com/tunnexio/tunnex/apps/api/internal/mcptoolapproval"
	"github.com/tunnexio/tunnex/apps/api/internal/mcptoolpolicy"
	"github.com/tunnexio/tunnex/apps/api/internal/mfa"
	"github.com/tunnexio/tunnex/apps/api/internal/nodes"
	"github.com/tunnexio/tunnex/apps/api/internal/ovpn"
	"github.com/tunnexio/tunnex/apps/api/internal/rbac"
	"github.com/tunnexio/tunnex/apps/api/internal/release"
	"github.com/tunnexio/tunnex/apps/api/internal/session"
	"github.com/tunnexio/tunnex/apps/api/internal/sites"
	"github.com/tunnexio/tunnex/apps/api/internal/tenancy"
	"github.com/tunnexio/tunnex/apps/api/internal/workflowprovenance"
)

// optionalStepUpBodyRoute reports the RBAC-0 D9 routes whose body (just `current_password`) is optional:
// deactivate and admin MFA reset had no body before step-up, so a bodyless call from an older client must
// reach the handler and get the clear step-up refusal, not a pre-auth decode failure.
func optionalStepUpBodyRoute(req *http.Request) bool {
	if req.Method != http.MethodPost || !strings.HasPrefix(req.URL.Path, "/api/v1/organizations/") ||
		!strings.Contains(req.URL.Path, "/members/") {
		return false
	}
	return strings.HasSuffix(req.URL.Path, "/deactivate") || strings.HasSuffix(req.URL.Path, "/mfa-reset")
}

// AuthFunc resolves the authenticated principal for a request, or nil if the
// request is unauthenticated. SessionAuth is the session-backed implementation.
type AuthFunc func(r *http.Request) *authctx.Principal

// Deps are the router's dependencies.
type Deps struct {
	Vault                      *vault.Service
	Sandboxes                  sandboxRepository
	SandboxRunnerEnrollment    sandboxRunnerEnrollmentRepository
	SandboxRunnerQualification sandboxRunnerQualificationRepository
	SandboxModuleState         string
	// Remains nil until enrollment, policy acknowledgement and SSH readiness are qualified.
	SandboxProvisioningReady func() bool
	SandboxWake              func()
	SandboxSkillsReady       func() bool
	EmailSettings            emailSettingsRepository
	PasswordPolicy           passwordPolicyRepository // PWD-POL-1
	DatabaseStatus           databaseStatusSource     // BYODB-UX-1 D5: the server administrators' Database card
	IPsecRuntime             ipsecRuntimeRepository
	IPsecStatus              ipsecStatusRepository
	IPsecEligibility         ipsecEligibilityRepository
	IPsecProviders           ipsecProviderRepository
	IPsecSealer              *crypto.Sealer
	IPsecConnections         ipsecConnectionRepository
	IPsecSettings            ipsecSettingsRepository
	AICredentials            *aigateway.Credentials
	AIWorkloads              *aigateway.Workloads
	AIStaticKeys             *aigateway.StaticKeys
	AIInternal               *aigateway.InternalEndpoints
	AIPolicies               *aigateway.Policies
	AIEngineInstalled        bool
	AIAllowPrivateHTTP       bool
	AITransport              aiTransportRepository
	TrustedProxies           []string
	AIAdapter                *aigateway.Adapter
	Connectivity             *connectivity.Store
	System                   *sqlc.Queries // deployment-wide settings (gateway control endpoint, licence, etc.)
	Orgs                     *tenancy.Service
	CliAuth                  *cliauth.Service
	Auth                     *auth.Service
	Members                  *tenancy.MembershipService
	Invites                  *invites.Service
	Nodes                    *nodes.Service
	AgentRuntimeOptIn        agentruntime.OptInFunc
	AgentRuntimePool         *pgxpool.Pool // explicit transaction owner; nil refuses runtime authentication
	AgentRuntimeNotify       agentruntime.Notifier
	AlertPublisher           alerts.Publisher
	AlertConfig              *alerts.ConfigService
	Devices                  *devices.Service
	Ovpn                     *ovpn.Service // OPEN (D-S9.1-6): OpenVPN PKI + export. CA loads lazily (D-S9.5-OPTIN a)
	Sites                    *sites.Service
	K8s                      *k8s.Service         // OPEN (all editions, S10.3): K8s cluster/Service connectivity
	Machine                  *machineauth.Service // OPEN (S10.2): machine credentials (GitOps operator identity)
	// Licence is the entitlement source. ⚠ Never nil in production; a nil manager would mean Community,
	// which is the fail-open default rather than a failure.
	Licence         *licence.Manager
	Sessions        *session.Store
	Mfa             *mfa.Service // OPEN (all editions): TOTP enrollment + login challenge (S7.5.5)
	MCPOAuth        *mcpoauth.Service
	MCPToolPolicy   *mcptoolpolicy.Service
	MCPToolApproval *mcptoolapproval.Service
	// MCPDecision reads the MCP tool activity the gateway decision path writes (AI-SEC-2).
	MCPDecision          *mcpdecision.Service
	WorkflowProvenance   *workflowprovenance.Service
	SSO                  ssoPort    // nil => open build (SSO endpoints return edition_required)
	Policy               policyPort // nil => open build (policy endpoints return edition_required)
	Beam                 *beam.Service
	AppAccess            appAccessPort
	ServerAccess         *serveraccess.Service
	AppDomains           appDomainsRepository
	FQDNResources        *fqdnresources.Service
	FQDNSettingNotify    fqdnSettingNotifier
	AgentTemplates       agentTemplatePort        // nil => open build (F09 endpoints return edition_required)
	AgentAccess          agentAccessPort          // licence-gated (F10 endpoints return edition_required when unentitled)
	AccessLog            accessLogPort            // nil => open build (access-log endpoints return edition_required)
	AccessEventRetention accessEventRetentionPort // nil => open build (retention endpoints return edition_required)
	AuditLogRetention    auditLogRetentionPort    // open in every edition; nil only in incomplete test composition
	IdpSync              idpSyncPort              // nil => open build (idp-sync endpoints return edition_required)
	// DeviceApprovalEnabled => false in the open build (S7.3 device posture endpoints
	// return edition_required). Named per-feature (NewDeviceApprovalEdition).
	DeviceApprovalEnabled bool
	// DeviceHealthEnabled => false in the open build (S7.5.3 device health/posture-check
	// endpoints return edition_required). Named per-feature (NewDeviceHealthEdition).
	DeviceHealthEnabled bool
	// MfaEnforceEnabled => false in the open build (S7.5.5 org enforce + admin-reset endpoints
	// return edition_required, and the enrollment gate never engages). NewMfaEnforceEdition().
	MfaEnforceEnabled bool
	CookieSecure      bool
	AppBaseURL        string
	GatewayControlURL string
	NodeAgentImage    string
	ReleaseStatus     *release.Status
	ReleaseBootstrap  *release.BootstrapRelease
	// ReleaseStatusProvider supplies an atomically refreshed, verified online
	// release status. Host mutation remains isolated in HostUpgrade's local runner.
	ReleaseStatusProvider func() *release.Status
	// ReleaseRefresh reads the signed release catalog now (UPG-UX-1 D4). Nil when update checks are
	// off or no catalog is configured.
	ReleaseRefresh func(context.Context) error
	HostUpgrade    *hostupgrade.Service
	// BackupCloud is the cloud-copy destination setting (BKP-UX-2).
	BackupCloud *backupcloud.Service
	// ⛔ SMTPConfigured — whether this deployment can send mail. Served by /meta so a screen can warn
	// BEFORE the operator acts rather than after a recipient never receives a link.
	SMTPConfigured bool
	// CORSAllowedOrigins are exact origins allowed cross-origin bearer access
	// (S6.2 desktop; app://tunnex). Empty = no CORS (pure same-origin).
	CORSAllowedOrigins []string
	AuthFn             AuthFunc
	// BearerFn resolves a CLI bearer credential (S5.1). Tried BEFORE the cookie
	// session; any invalid bearer (unknown/revoked/expired) is one generic 401
	// (no oracle) — the CLI recognizes expiry from its local expires_at.
	BearerFn BearerAuthFunc
	// MachineFn resolves a MACHINE credential (S10.2, `tnxm_`). Tried before the CLI bearer + cookie; a
	// distinct prefix means no collision. Same no-oracle refusal. A machine principal has no UserID and
	// attributes downstream mutations to a system actor.
	MachineFn BearerAuthFunc
}

// NewRouter builds the API router with the standard middleware chain and mounts
// the generated OpenAPI handlers.
//
// Middleware order matters: RequestID runs before the structured logger so the
// correlation ID is available when the access log is written; the OpenAPI
// validator runs before handlers so malformed requests never reach them.
func NewRouter(logger *slog.Logger, d Deps) (http.Handler, error) {
	d = shelvedSandboxDependencies(d)
	r := chi.NewRouter()

	r.Use(middleware.RequestID)
	// S13.1 (review #1 + #4): the RE-KEY throttle is registered BEFORE middleware.RealIP, and the order is the
	// whole fix.
	//
	// RealIP OVERWRITES r.RemoteAddr from client-supplied True-Client-IP / X-Real-IP / leftmost X-Forwarded-For.
	// Registered after it, the throttle keyed on a value the CALLER chooses — so varying one header gave every
	// request a fresh bucket and the cap never engaged, on an unauthenticated route that performs RSA
	// verification. chi's own RealIP is deprecated upstream as IP-spoofable for exactly this reason.
	//
	// Running before RealIP means the throttle sees the raw peer address, which the caller cannot forge. It also
	// puts it ahead of the OpenAPI request validator, so a refused request no longer pays a full body decode
	// first — the amplification the throttle exists to prevent was being spent before the throttle was consulted.
	r.Use(rekeyOnly(newRekeyThrottle(rekeyAttemptsPerMinute)))

	transport, err := newRequestTransport(d.TrustedProxies)
	if err != nil {
		return nil, err
	}
	r.Use(transport.middleware)
	r.Use(middleware.RealIP)
	// CORS runs early: it answers cross-origin preflights (OPTIONS) for the
	// allowlisted desktop origin before auth/validation, and never sends
	// Allow-Credentials (bearer only, cookies never cross) so the same-origin
	// cookie/CSRF posture is untouched. No-op when the allowlist is empty.
	if len(d.CORSAllowedOrigins) > 0 {
		r.Use(corsBearer(d.CORSAllowedOrigins))
	}
	r.Use(applog.Requests(logger))
	r.Use(middleware.Recoverer)
	r.Use(requestTimeout(30*time.Second, 65*time.Second))
	// API responses are never cacheable: some carry one-time secrets (a device's
	// server-generated private key / .conf), and none should be stored by an
	// intermediary proxy or the browser.
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			if isVaultRequest(req) {
				req.Body = http.MaxBytesReader(w, req.Body, vaultBodyLimit)
			}
			if strings.Contains(req.URL.Path, "/connectivity-sessions") || strings.Contains(req.URL.Path, "/connectivity-profile") || strings.Contains(req.URL.Path, "/app-access/") || strings.Contains(req.URL.Path, "/server-access") {
				// Bound escaped JSON before the OpenAPI/body decoder allocates it.
				req.Body = http.MaxBytesReader(w, req.Body, terminalMetadataBodyLimit(req))
			}
			next.ServeHTTP(w, req)
		})
	})

	// TODO(sandbox-reentry): docs/S-sandbox-shelved-main-reentry.md. Refuse
	// dormant product paths before authentication or request-body validation.
	r.Use(sandboxShelvedMiddleware)
	r.Use(appDomainRuntimeMiddleware(d.AppDomains))
	r.Use(aiTransportMiddleware(d.AITransport))
	// AI-KEYS-1: static keys have their own route, before the workload and
	// human paths, so they never reach the adapter's default closure.
	r.Use(staticKeyMiddleware(d.AIStaticKeys, d.AIAdapter))
	r.Use(workloadMiddleware(d.AIWorkloads, d.AIAdapter))
	// Attach the authenticated principal (if any) so downstream authorization can
	// fail closed. The org used for scoping is derived from this principal's
	// memberships, never from client input. A CLI bearer credential (S5.1) is
	// tried FIRST: bearer ≡ cookie for authorization. Any invalid bearer
	// (unknown/revoked/expired) is one generic 401 (no oracle); the CLI knows
	// its own expiry from the locally-stored expires_at.
	//
	// PRECEDENCE (intended): a request carries EITHER a bearer OR a cookie in
	// practice — the CLI sends no cookie and a browser never attaches an
	// Authorization header cross-site. An invalid bearer resolves to (nil,nil)
	// and falls through to the cookie path; a VALID bearer wins outright. A stale
	// bearer is therefore never a way to assume a cookie identity. The error
	// return of BearerFn is retained for a future path that needs a distinct
	// refusal; today it is always nil.
	if d.AuthFn != nil || d.BearerFn != nil || d.MachineFn != nil {
		r.Use(func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				// A MACHINE credential (`tnxm_`) is tried first; its prefix can't collide with the CLI's
				// `tnx_`, and an invalid one is (nil,nil) → falls through, never assumes a cookie identity.
				if d.MachineFn != nil {
					p, err := d.MachineFn(req)
					if err != nil {
						apierr.Write(w, req, err)
						return
					}
					if p != nil {
						next.ServeHTTP(w, req.WithContext(authctx.WithPrincipal(req.Context(), p)))
						return
					}
				}
				if d.BearerFn != nil {
					p, err := d.BearerFn(req)
					if err != nil {
						apierr.Write(w, req, err)
						return
					}
					if p != nil {
						next.ServeHTTP(w, req.WithContext(authctx.WithPrincipal(req.Context(), p)))
						return
					}
				}
				if d.AuthFn != nil {
					if p := d.AuthFn(req); p != nil {
						req = req.WithContext(authctx.WithPrincipal(req.Context(), p))
					}
				}
				next.ServeHTTP(w, req)
			})
		})
	}

	// CSRF protection for cookie-authenticated state changes.
	r.Use(csrfGuard)
	r.Use(runnerEnrollmentRequest)

	// S8.6 #6 compat shim: oapi-codegen's strict server decodes a JSON body UNCONDITIONALLY even
	// when the spec marks it optional (required: false) — a BODYLESS DELETE …/sites/{id}/bind (the
	// legacy caller shape #6 exists for) died on an EOF decode error BEFORE auth: sessionless
	// requests got 500 instead of 401 (the no-oracle posture broken) and the bodyless
	// sole-gateway path was unreachable over real HTTP (the unit tests constructed RequestObjects
	// directly — the fixture-fidelity trap; the spec-driven wire walk caught it). Rewrite the
	// empty body to the empty JSON object so the optional body is ACTUALLY optional on the wire.
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if req.ContentLength == 0 && (req.Method == http.MethodDelete &&
				strings.Contains(req.URL.Path, "/sites/") && strings.HasSuffix(req.URL.Path, "/bind") ||
				optionalStepUpBodyRoute(req)) {
				req.Body = io.NopCloser(strings.NewReader("{}"))
				req.ContentLength = 2
				req.Header.Set("Content-Type", "application/json")
			}
			next.ServeHTTP(w, req)
		})
	})

	// Runtime authentication must run before OpenAPI validation. Otherwise a
	// sessionless runtime request with a missing required query/body is answered
	// 400 by the validator before the machine bearer can be refused uniformly.
	// The same early boundary is needed for the human quota mutation; valid
	// sessions still proceed to strict validation and receive 400 for malformed
	// bodies.
	agentRuntime := agentruntime.New(d.AgentRuntimePool, d.AgentRuntimeOptIn)
	agentRuntime.SetNotifier(d.AgentRuntimeNotify)
	agentRuntime.SetAlertPublisher(d.AlertPublisher)
	if d.MCPToolApproval != nil {
		// A call that starts waiting for an approver is offered to alert delivery.
		d.MCPToolApproval.SetAlertPublisher(d.AlertPublisher)
	}
	r.Use(runtimeAuthMiddleware(agentRuntime))
	r.Use(aiInferenceMiddleware(d.AIAdapter))
	r.Use(authBeforeAgentValidation)
	r.Use(authBeforeSandboxValidation)

	// Validate every request against the spec; render failures as the envelope.
	swagger, err := api.GetSwagger()
	if err != nil {
		return nil, err
	}
	swagger.Servers = nil // don't enforce a server URL (we run behind nginx)
	srv := apiServer{vault: d.Vault, serverAccess: d.ServerAccess, runnerQualification: d.SandboxRunnerQualification, runnerEnrollment: d.SandboxRunnerEnrollment, appAccess: d.AppAccess, crossGatewaySettings: d.Orgs, crossGatewaySettingsNotify: d.FQDNSettingNotify, sandboxes: d.Sandboxes, sandboxModuleState: d.SandboxModuleState, sandboxProvisioningReady: d.SandboxProvisioningReady, sandboxWake: d.SandboxWake, sandboxSkillsReady: d.SandboxSkillsReady, emailSettings: d.EmailSettings, passwordPolicy: d.PasswordPolicy, databaseStatus: d.DatabaseStatus, ipsecStatus: d.IPsecStatus, ipsecRuntime: d.IPsecRuntime, ipsecEligibility: d.IPsecEligibility, ipsecProviders: d.IPsecProviders, ipsecSealer: d.IPsecSealer, ipsecConnections: d.IPsecConnections, ipsecSettings: d.IPsecSettings, aiWorkloads: d.AIWorkloads, aiStaticKeys: d.AIStaticKeys, aiInternal: d.AIInternal, aiCredentials: d.AICredentials, aiPolicies: d.AIPolicies, aiEngineInstalled: d.AIEngineInstalled, aiAllowPrivateHTTP: d.AIAllowPrivateHTTP, system: d.System, orgs: d.Orgs, licence: licenceOrCommunity(d.Licence), cliAuth: d.CliAuth, auth: d.Auth, members: d.Members, invites: d.Invites, nodes: d.Nodes, agentRuntime: agentRuntime, alertConfig: d.AlertConfig, devices: d.Devices, ovpn: d.Ovpn, sites: d.Sites, k8s: d.K8s, machine: d.Machine, sessions: d.Sessions, mfa: d.Mfa, mcpOAuth: d.MCPOAuth, mcpToolPolicy: d.MCPToolPolicy, mcpToolApproval: d.MCPToolApproval, mcpDecision: d.MCPDecision, workflowProvenance: d.WorkflowProvenance, sso: d.SSO, policy: d.Policy, fqdnResources: d.FQDNResources, fqdnSettingNotify: d.FQDNSettingNotify, agentTemplates: d.AgentTemplates, agentAccess: d.AgentAccess, accessLog: d.AccessLog, accessEventRetention: d.AccessEventRetention, auditLogRetention: d.AuditLogRetention, idpSync: d.IdpSync, deviceApprovalEnabled: d.DeviceApprovalEnabled, deviceHealthEnabled: d.DeviceHealthEnabled, mfaEnforceEnabled: d.MfaEnforceEnabled, cookieSecure: d.CookieSecure, appBaseURL: d.AppBaseURL, gatewayControlURL: d.GatewayControlURL, nodeAgentImage: d.NodeAgentImage, smtpConfigured: d.SMTPConfigured, releaseStatus: d.ReleaseStatus, releaseStatusProvider: d.ReleaseStatusProvider, releaseBootstrap: d.ReleaseBootstrap, hostUpgrade: d.HostUpgrade, backupCloud: d.BackupCloud}
	if d.ReleaseRefresh != nil {
		srv.upgradeCheck = &upgradeCheckGate{refresh: d.ReleaseRefresh}
	}
	if d.Beam != nil {
		srv.beam = d.Beam
	}
	srv.connectivity = d.Connectivity
	srv.appDomains = d.AppDomains
	srv.aiTransport = d.AITransport
	// Default-deny MFA-enrollment gate (S7.5.5 D8, enterprise): runs after auth attaches the
	// principal; a gated user is restricted to enrollment. Registered before the routes so it
	// wraps every operation (self-arming — a new endpoint is gated by construction).
	gate, err := srv.mfaEnrollmentGate(swagger)
	if err != nil {
		return nil, err
	}
	r.Use(gate)

	r.Use(srv.terminalRequestGuard)
	r.Use(srv.vaultRequestGuard)
	r.Use(aiUserInferenceMiddleware(d.AIAdapter, d.AIPolicies))
	r.Use(validateIPsecRuntimeIntent)
	r.Use(validateIPsecEligibilityRequest)
	r.Use(validateIPsecProviderRequest)
	r.Use(validateIPsecConfigurationCheck)
	r.Use(validateIPsecSettingsBody)
	r.Use(validateIPsecConnectionHeaders)
	r.Use(beamMiddleware(d.Beam))
	r.Use(oapimw.OapiRequestValidatorWithOptions(swagger, &oapimw.Options{
		ErrorHandlerWithOpts: func(_ context.Context, err error, w http.ResponseWriter, req *http.Request, opts oapimw.ErrorHandlerOpts) {
			if vaultRequestError(w, req, err, opts.StatusCode) || appAccessBodyLimitError(w, req, err) || serverAccessBodyLimitError(w, req, err) {
				return
			}
			message := "AI provider request is invalid"
			if isIPsecRuntimeIntentRequest(req) || isIPsecProviderRequest(req) || isIPsecEligibilityRequest(req) {
				apierr.Write(w, req, ipsecProviderError(ipsec.ErrConnectionInvalid))
				return
			}
			if isIPsecConfigurationCheckRequest(req) {
				apierr.Write(w, req, invalidIPsecConfiguration())
				return
			}
			if isIPsecConnectionRequest(req) {
				message = "invalid IPsec connection request"
			} else if isIPsecSettingsRequest(req) {
				message = "invalid IPsec settings request"
			} else if !isAIProviderRequest(req) {
				message = err.Error()
			}
			validationErrorHandler(w, message, opts.StatusCode)
		},
		Options: openapi3filter.Options{
			// The validator must NOT enforce security itself — authentication and
			// authorization are done in our handlers (authorize/requireVerifiedUser),
			// which produce the typed envelope. A noop here means "auth handled
			// elsewhere"; without it the validator would 401 even valid sessions.
			AuthenticationFunc: func(context.Context, *openapi3filter.AuthenticationInput) error { return nil },
		},
	}))

	strict := api.NewStrictHandlerWithOptions(srv, nil, api.StrictHTTPServerOptions{
		// Both hooks render typed *apierr.Error (and anything else) as the envelope.
		RequestErrorHandlerFunc: func(w http.ResponseWriter, r *http.Request, err error) {
			if vaultRequestError(w, r, err, http.StatusBadRequest) || appAccessBodyLimitError(w, r, err) || serverAccessBodyLimitError(w, r, err) {
				return
			}
			// The numeric validator uses floating-point bounds. Strict decode
			// remains authoritative for int64 overflow. Do not log body data.
			if isIPsecRuntimeIntentRequest(r) || isIPsecProviderRequest(r) || isIPsecEligibilityRequest(r) {
				apierr.Write(w, r, ipsecProviderError(ipsec.ErrConnectionInvalid))
				return
			}
			if isIPsecConfigurationCheckRequest(r) {
				apierr.Write(w, r, invalidIPsecConfiguration())
				return
			}
			if isIPsecConnectionRequest(r) {
				apierr.Write(w, r, ipsecConnectionError(ipsec.ErrConnectionInvalid))
				return
			}
			if isIPsecSettingsRequest(r) {
				apierr.Write(w, r, apierr.BadRequest("invalid_ipsec_settings", "invalid IPsec settings request"))
				return
			}
			apierr.Write(w, r, err)
		},
		ResponseErrorHandlerFunc: apierr.Write,
	})
	api.HandlerWithOptions(strict, api.ChiServerOptions{BaseRouter: r, ErrorHandlerFunc: func(w http.ResponseWriter, r *http.Request, err error) {
		if vaultRequestError(w, r, err, http.StatusBadRequest) {
			return
		}
		if isIPsecRuntimeIntentRequest(r) || isIPsecProviderRequest(r) || isIPsecEligibilityRequest(r) {
			apierr.Write(w, r, ipsecProviderError(ipsec.ErrConnectionInvalid))
			return
		}
		if isIPsecConfigurationCheckRequest(r) {
			apierr.Write(w, r, invalidIPsecConfiguration())
			return
		}
		if isIPsecConnectionRequest(r) {
			apierr.Write(w, r, ipsecConnectionError(ipsec.ErrConnectionInvalid))
			return
		}
		http.Error(w, err.Error(), http.StatusBadRequest)
	}})

	r.Get("/api/v1/organizations/{orgId}/server-access/sessions/{sessionId}/terminal", srv.terminalWebsocket)
	r.Get("/api/v1/server-access/editor/{sessionId}", srv.editorWebsocket)
	return r, nil
}

// Terminal websocket upgrades use independent authorization leases and idle/absolute
// session watchdogs; only the exact purpose route escapes the generic timer.
// requestTimeout preserves the API-wide deadline while leaving the managed
// runtime poll to its own OpenAPI-bounded wait_seconds timer. The poll contract
// permits a 60-second hold (the shipped client uses 30 seconds), so wrapping it
// in the generic 30-second deadline creates a race at the default and makes the
// upper half of the documented range impossible. Client cancellation and
// server shutdown still cancel the request context. A separate 65-second route
// deadline bounds the complete handler, including database reads around the
// maximum 60-second hold, while skipping only the shorter generic deadline.
func requestTimeout(timeout, runtimePollTimeout time.Duration) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		timed := middleware.Timeout(timeout)(next)
		pollTimed := middleware.Timeout(runtimePollTimeout)(next)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if isTerminalUpgradeRequest(r) || isEditorUpgradeRequest(r) {
				next.ServeHTTP(w, r)
				return
			}
			if r.URL.Path == "/api/v1/agent/runtime/poll" {
				pollTimed.ServeHTTP(w, r)
				return
			}
			if isAIInferencePath(r.URL.Path) {
				// The inference adapter owns these deadlines (body read, request or
				// stream timeout, idle cut and authorization lease).
				next.ServeHTTP(w, r)
				return
			}
			timed.ServeHTTP(w, r)
		})
	}
}

// isAIInferencePath matches only the exact inference routes the adapter serves
// on the public origin and the console path. Video job routes are not included.
func isAIInferencePath(path string) bool {
	route := ""
	switch {
	case strings.HasPrefix(path, "/ai/"):
		route = strings.TrimPrefix(path, "/ai")
	case strings.HasPrefix(path, "/api/v1/organizations/"):
		parts := strings.SplitN(strings.TrimPrefix(path, "/api/v1/organizations/"), "/", 2)
		if len(parts) != 2 || !strings.HasPrefix(parts[1], "ai-gateway/inference/") {
			return false
		}
		route = "/" + strings.TrimPrefix(parts[1], "ai-gateway/inference/")
	default:
		return false
	}
	mode, ok := aigateway.InferencePathMode(route)
	return ok && mode != aigateway.ModeVideoGeneration
}

// validationErrorHandler renders spec-validation failures as the error envelope.
// The middleware callback lacks the request, so request_id is omitted here.
func validationErrorHandler(w http.ResponseWriter, message string, statusCode int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(statusCode)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error": map[string]any{
			"code":    "validation_failed",
			"message": message,
		},
	})
}

// Provider bodies carry write-only secrets. Keep route detection independent of
// parameter binding so authorization and safe validation also cover malformed IDs.
func isAIProviderRequest(req *http.Request) bool {
	parts := strings.Split(req.URL.Path, "/")
	return len(parts) >= 7 && parts[1] == "api" && parts[2] == "v1" && parts[3] == "organizations" && parts[5] == "ai-gateway" && (parts[6] == "providers" || parts[6] == "models")
}

func authBeforeAgentValidation(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if strings.HasPrefix(req.URL.Path, "/api/v1/agent/runtime/") {
			if _, ok := agentruntime.IdentityFromContext(req.Context()); !ok {
				apierr.Write(w, req, runtimeUnauthorized())
				return
			}
		}
		if isAIProviderRequest(req) {
			if _, ok := authctx.PrincipalFrom(req.Context()); !ok {
				apierr.Write(w, req, apierr.New(401, "unauthenticated", "authentication required"))
				return
			}
			parts := strings.Split(req.URL.Path, "/")
			org, err := uuid.Parse(parts[4])
			if err != nil {
				apierr.Write(w, req, apierr.BadRequest("validation_failed", "AI provider request is invalid"))
				return
			}
			permission := rbac.PermAIProviderView
			if req.Method != http.MethodGet {
				permission = rbac.PermAIProviderManage
			}
			ctx, err := authorize(req.Context(), org, permission)
			if err == nil && req.Method != http.MethodGet {
				_, err = aiManagementActor(ctx)
			}
			if err != nil {
				apierr.Write(w, req, err)
				return
			}
			req = req.WithContext(ctx)
		}
		orgPath := strings.HasPrefix(req.URL.Path, "/api/v1/organizations/")
		protectedAgentMutation := req.Method == http.MethodPut &&
			(strings.HasSuffix(req.URL.Path, "/ai-gateway") || strings.HasSuffix(req.URL.Path, "/agent-quota") || strings.HasSuffix(req.URL.Path, "/agent-runtime-settings") || strings.HasSuffix(req.URL.Path, "/mcp-tool-policy"))
		protectedMCPOAuthStart := req.Method == http.MethodPost && strings.HasSuffix(req.URL.Path, "/mcp-oauth-connections")
		protectedFQDNMutation := strings.Contains(req.URL.Path, "/fqdn-resources") && req.Method != http.MethodGet
		protectedRetentionMutation := req.Method != http.MethodGet &&
			(strings.Contains(req.URL.Path, "/access-event-retention") || strings.Contains(req.URL.Path, "/audit-log-retention"))
		// Alerting carries write-only destination credentials. Authenticate before
		// schema validation so an anonymous caller cannot use malformed bodies or
		// a guessed destination identifier to probe the surface.
		protectedAIGateway := strings.Contains(req.URL.Path, "/ai-gateway/")
		protectedAlerting := strings.Contains(req.URL.Path, "/alerting-settings") || strings.Contains(req.URL.Path, "/alert-destinations")
		protectedNodeLifecycle := strings.Contains(req.URL.Path, "/nodes/lifecycle-claims/")
		if orgPath && (protectedAIGateway || protectedAgentMutation || protectedMCPOAuthStart || protectedAlerting || protectedFQDNMutation || protectedRetentionMutation || protectedNodeLifecycle) {
			if _, ok := authctx.PrincipalFrom(req.Context()); !ok {
				apierr.Write(w, req, apierr.New(http.StatusUnauthorized, "unauthenticated", "authentication required"))
				return
			}
		}
		next.ServeHTTP(w, req)
	})
}

// licenceOrCommunity guarantees a usable manager.
//
// ⛔ THE FAIL-OPEN DEFAULT, AND IT IS HERE SO THERE IS NO WINDOW WHERE A CAPABILITY ASKS AND NOTHING
// ANSWERS. A nil *Manager would panic on the first entitlement question; an empty one answers "Community",
// which is exactly what a deployment with no licence is entitled to.
func licenceOrCommunity(m *licence.Manager) *licence.Manager {
	if m == nil {
		return &licence.Manager{}
	}
	return m
}
