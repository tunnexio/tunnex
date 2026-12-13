package http

import (
	"context"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5/middleware"
	"github.com/google/uuid"
	openapi_types "github.com/oapi-codegen/runtime/types"

	"github.com/tunnexio/tunnex/apps/api/db/sqlc"
	"github.com/tunnexio/tunnex/apps/api/internal/api"
	"github.com/tunnexio/tunnex/apps/api/internal/apierr"
	"github.com/tunnexio/tunnex/apps/api/internal/idpsyncspec"
	"github.com/tunnexio/tunnex/apps/api/internal/rbac"
)

// idpSyncPort is the enterprise IdP-group-sync capability (S7.5.2). nil in the open build → every
// handler returns 403 edition_required (the established precedent). PollAll is the background
// poller's entry point (started only in the enterprise build).
type idpSyncPort interface {
	UpsertConfig(ctx context.Context, orgID uuid.UUID, provider string, in idpsyncspec.ConfigInput) (idpsyncspec.ConfigView, error)
	Health(ctx context.Context, orgID uuid.UUID, provider string) (idpsyncspec.HealthView, error)
	Trigger(ctx context.Context, orgID uuid.UUID, provider string) (idpsyncspec.HealthView, error)
	MapGroup(ctx context.Context, orgID uuid.UUID, provider string, in idpsyncspec.MapInput) (sqlc.UserGroup, error)
	UnmapGroup(ctx context.Context, orgID uuid.UUID, provider string, groupID uuid.UUID) error
	DirectoryGroups(ctx context.Context, orgID uuid.UUID, provider, q string) ([]idpsyncspec.DirectoryGroup, error)
	RemoveConfig(ctx context.Context, orgID uuid.UUID, provider string) error
	PollAll(ctx context.Context)
}

// PutIdpSyncConfig implements PUT /idp-sync/{provider}. Manage-level (a credential is a
// high-privilege object); authorize first (401-walk), then the edition gate.
func (s apiServer) PutIdpSyncConfig(ctx context.Context, req api.PutIdpSyncConfigRequestObject) (api.PutIdpSyncConfigResponseObject, error) {
	if _, err := authorize(ctx, req.OrgId, rbac.PermPolicyManage); err != nil {
		return nil, err
	}
	if s.idpSync == nil {
		return nil, editionRequired()
	}
	if req.Body == nil {
		return nil, apierr.BadRequest("invalid_request", "request body is required")
	}
	in := idpsyncspec.ConfigInput{
		OktaOrgURL: valueOrEmpty(req.Body.OktaOrgUrl), PrivateJWK: valueOrEmpty(req.Body.PrivateJwk), SSOConnectionID: req.Body.SsoConnectionId,
		ClientID:           req.Body.ClientId,
		ClientSecret:       req.Body.ClientSecret,
		ServiceAccountJSON: valueOrEmpty(req.Body.ServiceAccountJson),
		Enabled:            req.Body.Enabled != nil && *req.Body.Enabled || req.Provider != "okta" && req.Body.Enabled == nil, // Okta requires explicit opt-in
	}
	if req.Body.TenantId != nil {
		in.TenantID = *req.Body.TenantId
	}
	if req.Body.DelegatedAdminEmail != nil {
		in.DelegatedAdminEmail = string(*req.Body.DelegatedAdminEmail)
	}
	view, err := s.idpSync.UpsertConfig(ctx, req.OrgId, req.Provider, in)
	if err != nil {
		return nil, err
	}
	return api.PutIdpSyncConfig200JSONResponse{
		Body:    toAPIIdpSyncConfig(view),
		Headers: api.PutIdpSyncConfig200ResponseHeaders{XRequestId: middleware.GetReqID(ctx)},
	}, nil
}

// RemoveIdpSyncConfig implements DELETE /idp-sync/{provider} (SSO-UX-1 D16), with the permission and
// gate of the PUT beside it. The service refuses while any group is mapped to the provider.
func (s apiServer) RemoveIdpSyncConfig(ctx context.Context, req api.RemoveIdpSyncConfigRequestObject) (api.RemoveIdpSyncConfigResponseObject, error) {
	if _, err := authorize(ctx, req.OrgId, rbac.PermPolicyManage); err != nil {
		return nil, err
	}
	if s.idpSync == nil {
		return nil, editionRequired()
	}
	if err := s.idpSync.RemoveConfig(ctx, req.OrgId, req.Provider); err != nil {
		return nil, err
	}
	return api.RemoveIdpSyncConfig204Response{
		Headers: api.RemoveIdpSyncConfig204ResponseHeaders{XRequestId: middleware.GetReqID(ctx)},
	}, nil
}

func valueOrEmpty(v *string) string {
	if v == nil {
		return ""
	}
	return *v
}

// GetIdpSyncHealth implements GET /idp-sync/{provider}/health (view-level).
func (s apiServer) GetIdpSyncHealth(ctx context.Context, req api.GetIdpSyncHealthRequestObject) (api.GetIdpSyncHealthResponseObject, error) {
	if _, err := authorize(ctx, req.OrgId, rbac.PermPolicyView); err != nil {
		return nil, err
	}
	if s.idpSync == nil {
		return nil, editionRequired()
	}
	h, err := s.idpSync.Health(ctx, req.OrgId, req.Provider)
	if err != nil {
		return nil, err
	}
	return api.GetIdpSyncHealth200JSONResponse{
		Body:    toAPIIdpSyncHealth(h),
		Headers: api.GetIdpSyncHealth200ResponseHeaders{XRequestId: middleware.GetReqID(ctx)},
	}, nil
}

// TriggerIdpSync implements POST /idp-sync/{provider}/trigger (manage-level; it mutates access).
func (s apiServer) TriggerIdpSync(ctx context.Context, req api.TriggerIdpSyncRequestObject) (api.TriggerIdpSyncResponseObject, error) {
	if _, err := authorize(ctx, req.OrgId, rbac.PermPolicyManage); err != nil {
		return nil, err
	}
	if s.idpSync == nil {
		return nil, editionRequired()
	}
	h, err := s.idpSync.Trigger(ctx, req.OrgId, req.Provider)
	if err != nil {
		return nil, err
	}
	return api.TriggerIdpSync200JSONResponse{
		Body:    toAPIIdpSyncHealth(h),
		Headers: api.TriggerIdpSync200ResponseHeaders{XRequestId: middleware.GetReqID(ctx)},
	}, nil
}

// MapIdpGroup implements POST /idp-sync/{provider}/groups (manage-level).
func (s apiServer) MapIdpGroup(ctx context.Context, req api.MapIdpGroupRequestObject) (api.MapIdpGroupResponseObject, error) {
	if _, err := authorize(ctx, req.OrgId, rbac.PermPolicyManage); err != nil {
		return nil, err
	}
	if s.idpSync == nil {
		return nil, editionRequired()
	}
	if req.Body == nil {
		return nil, apierr.BadRequest("invalid_request", "request body is required")
	}
	in := idpsyncspec.MapInput{IdpGroupID: req.Body.IdpGroupId}
	if req.Body.Name != nil {
		in.Name = *req.Body.Name
	}
	if req.Body.GroupId != nil {
		gid := uuid.UUID(*req.Body.GroupId)
		in.GroupID = &gid
	}
	g, err := s.idpSync.MapGroup(ctx, req.OrgId, req.Provider, in)
	if err != nil {
		return nil, err
	}
	group, err := s.groupListResponse(ctx, req.OrgId, g.ID)
	if err != nil {
		return nil, err
	}
	return api.MapIdpGroup200JSONResponse{
		Body:    group,
		Headers: api.MapIdpGroup200ResponseHeaders{XRequestId: middleware.GetReqID(ctx)},
	}, nil
}

// ListIdpDirectoryGroups implements GET /idp-sync/{provider}/directory-groups (SSO-UX-1 D10): the
// directory's groups, for choosing one to map. Manage-level, the permission of mapping itself: whoever
// may map any group ID may read the names. Authorize first (401-walk), then the edition gate, exactly
// as MapIdpGroup.
func (s apiServer) ListIdpDirectoryGroups(ctx context.Context, req api.ListIdpDirectoryGroupsRequestObject) (api.ListIdpDirectoryGroupsResponseObject, error) {
	if _, err := authorize(ctx, req.OrgId, rbac.PermPolicyManage); err != nil {
		return nil, err
	}
	if s.idpSync == nil {
		return nil, editionRequired()
	}
	// Each listing is a request to the organization's identity provider, started from a search field.
	// It has a budget per organization and provider, counted where every API replica sees it, and is
	// charged only for a caller who may list. A budget that cannot be checked refuses: an unlimited
	// listing is not the fallback.
	if s.sessions == nil {
		return nil, directorySearchUnavailable()
	}
	allowed, wait, err := s.sessions.DirectoryListingAllowed(ctx, req.OrgId, req.Provider)
	if err != nil {
		return nil, directorySearchUnavailable()
	}
	if !allowed {
		limited := apierr.New(http.StatusTooManyRequests, "rate_limited", "Too many searches. Wait a moment and try again.")
		limited.RetryAfter = int((wait + time.Second - 1) / time.Second)
		return nil, limited
	}
	groups, err := s.idpSync.DirectoryGroups(ctx, req.OrgId, req.Provider, valueOrEmpty(req.Params.Q))
	if err != nil {
		return nil, err
	}
	body := api.IdpDirectoryGroupList{Groups: make([]api.IdpDirectoryGroup, 0, len(groups))}
	for _, g := range groups {
		body.Groups = append(body.Groups, api.IdpDirectoryGroup{Id: g.ID, Name: g.Name, Mapped: g.Mapped})
	}
	return api.ListIdpDirectoryGroups200JSONResponse{
		Body:    body,
		Headers: api.ListIdpDirectoryGroups200ResponseHeaders{XRequestId: middleware.GetReqID(ctx)},
	}, nil
}

func directorySearchUnavailable() error {
	return apierr.New(http.StatusServiceUnavailable, "directory_search_unavailable", "Search is unavailable right now. Try again.")
}

// UnmapIdpGroup implements DELETE /idp-sync/{provider}/groups/{groupId} (manage-level).
func (s apiServer) UnmapIdpGroup(ctx context.Context, req api.UnmapIdpGroupRequestObject) (api.UnmapIdpGroupResponseObject, error) {
	if _, err := authorize(ctx, req.OrgId, rbac.PermPolicyManage); err != nil {
		return nil, err
	}
	if s.idpSync == nil {
		return nil, editionRequired()
	}
	if err := s.idpSync.UnmapGroup(ctx, req.OrgId, req.Provider, uuid.UUID(req.GroupId)); err != nil {
		return nil, err
	}
	return api.UnmapIdpGroup204Response{
		Headers: api.UnmapIdpGroup204ResponseHeaders{XRequestId: middleware.GetReqID(ctx)},
	}, nil
}

func toAPIIdpSyncConfig(v idpsyncspec.ConfigView) api.IdpSyncConfig {
	out := api.IdpSyncConfig{
		Provider:   api.IdpSyncConfigProvider(v.Provider),
		ClientId:   v.ClientID,
		Enabled:    v.Enabled,
		LastSyncOk: v.LastSyncOk,
		SyncHealth: v.SyncHealth,
	}
	if v.SecretFingerprint != "" {
		out.SecretFingerprint = &v.SecretFingerprint
	}
	if v.OktaOrgURL != "" {
		out.OktaOrgUrl = &v.OktaOrgURL
	}
	out.SsoConnectionId = v.SSOConnectionID
	if v.TenantID != "" {
		out.TenantId = &v.TenantID
	}
	if v.DelegatedAdminEmail != "" {
		email := openapi_types.Email(v.DelegatedAdminEmail)
		out.DelegatedAdminEmail = &email
	}
	if v.LastSyncError != "" {
		out.LastSyncError = &v.LastSyncError
	}
	out.LastSyncAt = v.LastSyncAt
	return out
}

func toAPIIdpSyncHealth(v idpsyncspec.HealthView) api.IdpSyncHealth {
	out := api.IdpSyncHealth{
		Enabled: v.Enabled, ClientId: v.ClientID, SsoConnectionId: v.SSOConnectionID,
		ProvisioningAllowed: v.ProvisioningAllowed,
		Provider:            api.IdpSyncHealthProvider(v.Provider),
		SyncHealth:          v.SyncHealth,
		LastSyncOk:          v.LastSyncOk,
	}
	if v.LastSyncError != "" {
		out.LastSyncError = &v.LastSyncError
	}
	if v.OktaOrgURL != "" {
		out.OktaOrgUrl = &v.OktaOrgURL
	}
	out.LastSyncAt = v.LastSyncAt
	failed := v.CredentialCheckFailed
	out.CredentialCheckFailed = &failed
	return out
}
