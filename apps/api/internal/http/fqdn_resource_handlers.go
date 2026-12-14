package http

import (
	"context"
	"net/http"
	"time"

	"github.com/google/uuid"
	openapi_types "github.com/oapi-codegen/runtime/types"

	"github.com/tunnexio/tunnex/apps/api/internal/api"
	"github.com/tunnexio/tunnex/apps/api/internal/apierr"
	"github.com/tunnexio/tunnex/apps/api/internal/fqdnresources"
	"github.com/tunnexio/tunnex/apps/api/internal/licence"
	"github.com/tunnexio/tunnex/apps/api/internal/rbac"
)

func (s apiServer) fqdnService() (*fqdnresources.Service, error) {
	if s.fqdnResources == nil {
		return nil, apierr.New(http.StatusServiceUnavailable, "fqdn_resource_service_unavailable", "FQDN resource service is unavailable")
	}
	return s.fqdnResources, nil
}
func fqdnInput(in api.FQDNResourceRequest) fqdnresources.Input {
	out := fqdnresources.Input{Name: in.Name, FQDN: in.Fqdn, Protocol: string(in.Protocol), PortLow: in.PortLow, PortHigh: in.PortHigh, Label: in.Label, ExpectedImpactToken: in.ExpectedImpactToken}
	if p := in.ApplicationIpsecPath; p != nil {
		out.ApplicationIPsecPath = &fqdnresources.ApplicationIPsecPath{ConnectionID: p.ConnectionId, ConfigurationRevision: p.ConfigurationRevision}
	}
	if in.ResolverContext != nil {
		out.Context = &fqdnresources.Context{SiteID: in.ResolverContext.SiteId, GatewayID: in.ResolverContext.GatewayId}
	}
	return out
}
func toAPIFQDNResource(r fqdnresources.Resource) api.FQDNResource {
	out := api.FQDNResource{Id: r.ID, OrgId: r.OrgID, Name: r.Name, Fqdn: r.FQDN, Protocol: api.FQDNResourceProtocol(r.Protocol), PortLow: r.PortLow, PortHigh: r.PortHigh, Label: r.Label, Generation: r.Generation, State: api.FQDNResourceState(r.State), AnswerCount: r.AnswerCount, EffectiveTtlSeconds: r.EffectiveTTLSeconds, RefreshedAt: r.RefreshedAt, LastGoodAt: r.LastGoodAt, CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt, DestinationKind: "fqdn", ArchivedAt: r.ArchivedAt, DroppedAddresses: r.DroppedAddresses, HasHistory: r.HasHistory, Updating: r.Updating}
	if out.DroppedAddresses == nil {
		out.DroppedAddresses = []string{}
	}
	if g := r.ResolvedByGateway; g != nil {
		out.ResolvedByGateway = &struct {
			Id   openapi_types.UUID `json:"id"`
			Name string             `json:"name"`
		}{Id: g.ID, Name: g.Name}
	}
	if p := r.ApplicationIPsecPath; p != nil {
		out.ApplicationIpsecPath = &api.FQDNApplicationIPsecPath{ConnectionId: p.ConnectionID, ConfigurationRevision: p.ConfigurationRevision}
	}
	if r.Context != nil {
		out.ResolverContext = &api.FQDNResolverContext{SiteId: r.Context.SiteID, GatewayId: r.Context.GatewayID, SiteName: r.Context.SiteName, GatewayName: r.Context.GatewayName}
		if r.Context.Config != nil {
			config := toAPIFQDNResolverConfig(*r.Context.Config)
			out.ResolverContext.ResolverConfig = &config
		}
	}
	if r.ResolverProfile != nil {
		out.ResolverProfileSelection = &api.FQDNResolverProfileSelection{Id: r.ResolverProfile.ID, Name: r.ResolverProfile.Name, ProviderHint: api.FQDNResolverProfileSelectionProviderHint(r.ResolverProfile.ProviderHint), MatchedSuffix: r.ResolverProfile.MatchedSuffix, ConfigVersion: r.ResolverProfile.ConfigVersion}
	}
	return out
}

func toAPIRuleReferences(in []fqdnresources.RuleReference) []api.FQDNResourceRuleReference {
	out := make([]api.FQDNResourceRuleReference, len(in))
	for i, ref := range in {
		out[i] = api.FQDNResourceRuleReference{Id: ref.ID, SourceKind: api.FQDNResourceRuleReferenceSourceKind(ref.SourceKind), SourceName: ref.SourceName, Enabled: ref.Enabled}
	}
	return out
}

func toAPIFQDNResolverConfig(c fqdnresources.ResolverConfig) api.FQDNResolverContextConfig {
	endpoints := make([]api.FQDNResolverEndpoint, len(c.Endpoints))
	for i, endpoint := range c.Endpoints {
		endpoints[i] = api.FQDNResolverEndpoint{Address: endpoint.Address, Port: endpoint.Port, Transport: api.FQDNResolverEndpointTransport(endpoint.Transport)}
	}
	profiles := make([]api.FQDNResolverProfile, len(c.Profiles))
	for i, profile := range c.Profiles {
		profileEndpoints := make([]api.FQDNResolverEndpoint, len(profile.Endpoints))
		for j, endpoint := range profile.Endpoints {
			profileEndpoints[j] = api.FQDNResolverEndpoint{Address: endpoint.Address, Port: endpoint.Port, Transport: api.FQDNResolverEndpointTransport(endpoint.Transport)}
		}
		profiles[i] = api.FQDNResolverProfile{Id: profile.ID, Name: profile.Name, ProviderHint: api.FQDNResolverProfileProviderHint(profile.ProviderHint), ZoneSuffixes: profile.ZoneSuffixes, Endpoints: profileEndpoints, LegacyDefault: profile.LegacyDefault, IpsecPath: toAPIFQDNIPsecPath(profile.IPsecPath), StaticRecords: toAPIStaticRecords(profile.StaticRecords), LanListener: toAPILANListener(profile.LANListener)}
	}
	return api.FQDNResolverContextConfig{Id: c.ID, OrgId: c.OrgID, SiteId: c.SiteID, GatewayId: c.GatewayID, Version: c.Version, State: api.FQDNResolverContextConfigState(c.State), ProviderHint: (*api.FQDNResolverContextConfigProviderHint)(c.ProviderHint), Endpoints: endpoints, Profiles: profiles, CreatedAt: c.CreatedAt}
}

func toAPIFQDNIPsecPath(path *fqdnresources.ResolverIPsecPath) *api.FQDNResolverIPsecPath {
	if path == nil {
		return nil
	}
	return &api.FQDNResolverIPsecPath{ConnectionId: path.ConnectionID, ConfigurationRevision: path.ConfigurationRevision, SourceAddress: path.SourceAddress}
}
func fromAPIFQDNIPsecPath(path *api.FQDNResolverIPsecPath) *fqdnresources.ResolverIPsecPath {
	if path == nil {
		return nil
	}
	return &fqdnresources.ResolverIPsecPath{ConnectionID: path.ConnectionId, ConfigurationRevision: path.ConfigurationRevision, SourceAddress: path.SourceAddress}
}
func fqdnResolverProfiles(in []api.FQDNResolverProfileRequest) []fqdnresources.ResolverProfile {
	out := make([]fqdnresources.ResolverProfile, len(in))
	for i, profile := range in {
		out[i] = fqdnresources.ResolverProfile{Name: profile.Name, ProviderHint: string(profile.ProviderHint), ZoneSuffixes: append([]string(nil), profile.ZoneSuffixes...), Endpoints: fqdnResolverEndpoints(profile.Endpoints), IPsecPath: fromAPIFQDNIPsecPath(profile.IpsecPath), StaticRecords: fromAPIStaticRecords(profile.StaticRecords), LANListener: fromAPILANListener(profile.LanListener)}
	}
	return out
}

func toAPIStaticRecords(records []fqdnresources.ResolverStaticRecord) *[]api.FQDNStaticRecord {
	if len(records) == 0 {
		return nil
	}
	out := make([]api.FQDNStaticRecord, len(records))
	for i, r := range records {
		out[i] = api.FQDNStaticRecord{Name: r.Name, Type: api.FQDNStaticRecordType(r.Type), Value: r.Value, Ttl: r.TTL}
	}
	return &out
}
func fromAPIStaticRecords(records *[]api.FQDNStaticRecord) []fqdnresources.ResolverStaticRecord {
	if records == nil {
		return nil
	}
	out := make([]fqdnresources.ResolverStaticRecord, len(*records))
	for i, r := range *records {
		out[i] = fqdnresources.ResolverStaticRecord{Name: r.Name, Type: string(r.Type), Value: r.Value, TTL: r.Ttl}
	}
	return out
}
func toAPILANListener(listener *fqdnresources.ResolverLANListener) *api.FQDNResolverLANListener {
	if listener == nil {
		return nil
	}
	out := &api.FQDNResolverLANListener{Address: listener.Address, Interface: listener.Interface, AllowedSources: append([]string(nil), listener.AllowedSources...)}
	if len(listener.DefaultUpstreams) > 0 {
		upstreams := append([]string(nil), listener.DefaultUpstreams...)
		out.DefaultUpstreams = &upstreams
	}
	return out
}
func fromAPILANListener(listener *api.FQDNResolverLANListener) *fqdnresources.ResolverLANListener {
	if listener == nil {
		return nil
	}
	out := &fqdnresources.ResolverLANListener{Address: listener.Address, Interface: listener.Interface, AllowedSources: append([]string(nil), listener.AllowedSources...)}
	if listener.DefaultUpstreams != nil {
		out.DefaultUpstreams = append([]string(nil), (*listener.DefaultUpstreams)...)
	}
	return out
}

func fqdnResolverEndpoints(in []api.FQDNResolverEndpoint) []fqdnresources.ResolverEndpoint {
	out := make([]fqdnresources.ResolverEndpoint, len(in))
	for i, endpoint := range in {
		out[i] = fqdnresources.ResolverEndpoint{Address: endpoint.Address, Port: endpoint.Port, Transport: string(endpoint.Transport)}
	}
	return out
}

func (s apiServer) ListFQDNResources(ctx context.Context, req api.ListFQDNResourcesRequestObject) (api.ListFQDNResourcesResponseObject, error) {
	if _, err := authorize(ctx, req.OrgId, rbac.PermFQDNResourceView); err != nil {
		return nil, err
	}
	svc, err := s.fqdnService()
	if err != nil {
		return nil, err
	}
	rs, err := svc.List(ctx, req.OrgId)
	if err != nil {
		return nil, err
	}
	out := make([]api.FQDNResource, len(rs))
	for i, r := range rs {
		out[i] = toAPIFQDNResource(r)
	}
	return api.ListFQDNResources200JSONResponse(out), nil
}
func (s apiServer) CreateFQDNResource(ctx context.Context, req api.CreateFQDNResourceRequestObject) (api.CreateFQDNResourceResponseObject, error) {
	if _, err := authorize(ctx, req.OrgId, rbac.PermFQDNResourceManage); err != nil {
		return nil, err
	}
	if req.Body == nil {
		return nil, apierr.BadRequest("invalid_request", "request body is required")
	}
	svc, err := s.fqdnService()
	if err != nil {
		return nil, err
	}
	uid, sys, cause := auditActor(ctx)
	r, err := svc.Create(ctx, req.OrgId, fqdnInput(*req.Body), uid, sys, cause)
	if err != nil {
		return nil, err
	}
	return api.CreateFQDNResource201JSONResponse(toAPIFQDNResource(r)), nil
}
func (s apiServer) UpdateFQDNResource(ctx context.Context, req api.UpdateFQDNResourceRequestObject) (api.UpdateFQDNResourceResponseObject, error) {
	if _, err := authorize(ctx, req.OrgId, rbac.PermFQDNResourceManage); err != nil {
		return nil, err
	}
	if req.Body == nil {
		return nil, apierr.BadRequest("invalid_request", "request body is required")
	}
	svc, err := s.fqdnService()
	if err != nil {
		return nil, err
	}
	uid, sys, cause := auditActor(ctx)
	r, err := svc.Update(ctx, req.OrgId, req.ResourceId, fqdnInput(*req.Body), uid, sys, cause)
	if err != nil {
		return nil, err
	}
	// FQDN-UX-1 D4: an enforcement edit may have withdrawn the active
	// generation; gateways must drop the old allows on the next fetch.
	s.notifyFQDNSettingCommitted(ctx, req.OrgId)
	return api.UpdateFQDNResource200JSONResponse(toAPIFQDNResource(r)), nil
}
func (s apiServer) GetFQDNResourceDetail(ctx context.Context, req api.GetFQDNResourceDetailRequestObject) (api.GetFQDNResourceDetailResponseObject, error) {
	if _, err := authorize(ctx, req.OrgId, rbac.PermFQDNResourceView); err != nil {
		return nil, err
	}
	svc, err := s.fqdnService()
	if err != nil {
		return nil, err
	}
	d, err := svc.Detail(ctx, req.OrgId, req.ResourceId)
	if err != nil {
		return nil, err
	}
	refs := toAPIRuleReferences(d.ReferencingRules)
	return api.GetFQDNResourceDetail200JSONResponse{Resource: toAPIFQDNResource(d.Resource), ActiveAnswerAddresses: d.ActiveAnswers, StatusSource: api.FQDNResourceDetailStatusSource(d.StatusSource), ObservedAt: d.ObservedAt, FreshUntilAt: d.FreshUntilAt, ServerReason: d.ServerReason, NextAction: api.FQDNResourceDetailNextAction(d.NextAction), ResolverReady: d.ResolverReady, ReferencingRuleCount: d.ReferencingRuleCount, ReferencingRules: refs, ReferencesTruncated: d.ReferencesTruncated, Audit: api.FQDNResourceAuditProjection{TargetType: api.FQDNResourceAuditProjectionTargetTypeFQDNResource, TargetId: req.ResourceId, LatestEventAt: d.Audit.LatestEventAt}}, nil
}
func (s apiServer) GetFQDNResourceImpact(ctx context.Context, req api.GetFQDNResourceImpactRequestObject) (api.GetFQDNResourceImpactResponseObject, error) {
	if _, err := authorize(ctx, req.OrgId, rbac.PermFQDNResourceView); err != nil {
		return nil, err
	}
	svc, err := s.fqdnService()
	if err != nil {
		return nil, err
	}
	i, err := svc.Impact(ctx, req.OrgId, req.ResourceId)
	if err != nil {
		return nil, err
	}
	return api.GetFQDNResourceImpact200JSONResponse{ResourceId: req.ResourceId, ReferencingRuleCount: i.ReferencingRuleCount, ReferencingRuleIds: i.ReferencingRuleIDs, ReferencingRules: toAPIRuleReferences(i.ReferencingRules), RuleIdsTruncated: i.RuleIDsTruncated, GenerationWithdrawalRequired: i.GenerationWithdrawalRequired}, nil
}
func (s apiServer) PreviewFQDNResourceImpact(ctx context.Context, req api.PreviewFQDNResourceImpactRequestObject) (api.PreviewFQDNResourceImpactResponseObject, error) {
	if _, err := authorize(ctx, req.OrgId, rbac.PermFQDNResourceManage); err != nil {
		return nil, err
	}
	if req.Body == nil {
		return nil, apierr.BadRequest("invalid_request", "request body is required")
	}
	svc, err := s.fqdnService()
	if err != nil {
		return nil, err
	}
	p, err := svc.Preview(ctx, req.OrgId, req.ResourceId, fqdnInput(*req.Body))
	if err != nil {
		return nil, err
	}
	return api.PreviewFQDNResourceImpact200JSONResponse{ResourceId: req.ResourceId, EnforcementInputsChanged: p.EnforcementInputsChanged, ReferencingRuleCount: p.ReferencingRuleCount, ReferencingRuleIds: p.ReferencingRuleIDs, ReferencingRules: toAPIRuleReferences(p.ReferencingRules), RuleIdsTruncated: p.RuleIDsTruncated, GenerationWithdrawalRequired: p.GenerationWithdrawalRequired, MutationAllowed: p.MutationAllowed, RefusalReason: p.RefusalReason, ExpectedImpactToken: p.ExpectedImpactToken}, nil
}
func (s apiServer) DeleteFQDNResource(ctx context.Context, req api.DeleteFQDNResourceRequestObject) (api.DeleteFQDNResourceResponseObject, error) {
	if _, err := authorize(ctx, req.OrgId, rbac.PermFQDNResourceManage); err != nil {
		return nil, err
	}
	svc, err := s.fqdnService()
	if err != nil {
		return nil, err
	}
	uid, sys, cause := auditActor(ctx)
	archived, err := svc.Delete(ctx, req.OrgId, req.ResourceId, uid, sys, cause)
	if err != nil {
		return nil, err
	}
	// FQDN-UX-1 D3: archiving withdraws the active generation.
	s.notifyFQDNSettingCommitted(ctx, req.OrgId)
	return api.DeleteFQDNResource200JSONResponse{Archived: archived}, nil
}
func (s apiServer) GetFQDNResourceSetting(ctx context.Context, req api.GetFQDNResourceSettingRequestObject) (api.GetFQDNResourceSettingResponseObject, error) {
	if _, err := authorize(ctx, req.OrgId, rbac.PermFQDNResourceView); err != nil {
		return nil, err
	}
	svc, err := s.fqdnService()
	if err != nil {
		return nil, err
	}
	enabled, err := svc.Setting(ctx, req.OrgId)
	if err != nil {
		return nil, err
	}
	return api.GetFQDNResourceSetting200JSONResponse{Enabled: enabled}, nil
}
func (s apiServer) GetFQDNResourceSettingImpact(ctx context.Context, req api.GetFQDNResourceSettingImpactRequestObject) (api.GetFQDNResourceSettingImpactResponseObject, error) {
	if _, err := authorize(ctx, req.OrgId, rbac.PermFQDNResourceManage); err != nil {
		return nil, err
	}
	svc, err := s.fqdnService()
	if err != nil {
		return nil, err
	}
	impact, err := svc.SettingImpact(ctx, req.OrgId)
	if err != nil {
		return nil, err
	}
	entitled := licence.Has(s.licence.Evaluate(time.Now()).Tier, licence.FeatFQDNResources)
	return api.GetFQDNResourceSettingImpact200JSONResponse{Enabled: impact.Enabled, EnforcementReadyRuleCount: impact.EnforcementReadyRuleCount, EnforcementReadyRuleIds: impact.EnforcementReadyRuleIDs, RuleIdsTruncated: impact.RuleIDsTruncated, EntitlementAvailable: entitled, ExpectedImpactToken: impact.ExpectedImpactToken}, nil
}
func (s apiServer) SetFQDNResourceEnabled(ctx context.Context, req api.SetFQDNResourceEnabledRequestObject) (api.SetFQDNResourceEnabledResponseObject, error) {
	if _, err := authorize(ctx, req.OrgId, rbac.PermFQDNResourceManage); err != nil {
		return nil, err
	}
	if req.Body == nil {
		return nil, apierr.BadRequest("invalid_request", "request body is required")
	}
	// Permission precedes entitlement. Disabling remains available after expiry;
	// only enabling an enforcement capability needs the named entitlement.
	if req.Body.Enabled && !licence.Has(s.licence.Evaluate(time.Now()).Tier, licence.FeatFQDNResources) {
		return nil, apierr.New(http.StatusForbidden, "entitlement_required", "FQDN enforcement requires the fqdn_resources licence feature")
	}
	svc, err := s.fqdnService()
	if err != nil {
		return nil, err
	}
	uid, sys, cause := auditActor(ctx)
	if err := svc.SetSetting(ctx, req.OrgId, req.Body.Enabled, req.Body.ExpectedImpactToken, uid, sys, cause); err != nil {
		return nil, err
	}
	// The setting transaction is durable before this wake. An opt-out therefore
	// withdraws FQDN tuples from the next authoritative desired-state fetch.
	s.notifyFQDNSettingCommitted(ctx, req.OrgId)
	return api.SetFQDNResourceEnabled200JSONResponse{Enabled: req.Body.Enabled}, nil
}

func (s apiServer) notifyFQDNSettingCommitted(ctx context.Context, orgID uuid.UUID) {
	if s.fqdnSettingNotify != nil {
		s.fqdnSettingNotify.InvalidateOrg(ctx, orgID)
	}
}

func (s apiServer) GetFQDNResolverContextConfig(ctx context.Context, req api.GetFQDNResolverContextConfigRequestObject) (api.GetFQDNResolverContextConfigResponseObject, error) {
	if _, err := authorize(ctx, req.OrgId, rbac.PermFQDNResourceView); err != nil {
		return nil, err
	}
	svc, err := s.fqdnService()
	if err != nil {
		return nil, err
	}
	config, err := svc.ResolverConfig(ctx, req.OrgId, req.SiteId, req.GatewayId)
	if err != nil {
		return nil, err
	}
	return api.GetFQDNResolverContextConfig200JSONResponse(toAPIFQDNResolverConfig(config)), nil
}

func (s apiServer) SetFQDNResolverContextConfig(ctx context.Context, req api.SetFQDNResolverContextConfigRequestObject) (api.SetFQDNResolverContextConfigResponseObject, error) {
	if _, err := authorize(ctx, req.OrgId, rbac.PermFQDNResourceManage); err != nil {
		return nil, err
	}
	if req.Body == nil {
		return nil, apierr.BadRequest("invalid_request", "request body is required")
	}
	svc, err := s.fqdnService()
	if err != nil {
		return nil, err
	}
	uid, sys, cause := auditActor(ctx)
	var config fqdnresources.ResolverConfig
	if req.Body.Profiles != nil {
		if req.Body.Endpoints != nil {
			return nil, apierr.BadRequest("ambiguous_resolver_config", "send profiles or legacy endpoints, not both")
		}
		config, err = svc.SetResolverProfiles(ctx, req.OrgId, req.SiteId, req.GatewayId, uid, sys, cause, fqdnResolverProfiles(*req.Body.Profiles))
	} else if req.Body.Endpoints != nil {
		var providerHint *string
		if req.Body.ProviderHint != nil {
			provider := string(*req.Body.ProviderHint)
			providerHint = &provider
		}
		config, err = svc.SetResolverConfig(ctx, req.OrgId, req.SiteId, req.GatewayId, uid, sys, cause, providerHint, fqdnResolverEndpoints(*req.Body.Endpoints))
	} else {
		return nil, apierr.BadRequest("invalid_resolver_config", "profiles are required")
	}
	if err != nil {
		return nil, err
	}
	s.notifyFQDNSettingCommitted(ctx, req.OrgId)
	return api.SetFQDNResolverContextConfig200JSONResponse(toAPIFQDNResolverConfig(config)), nil
}

func (s apiServer) DeleteFQDNResolverContextConfig(ctx context.Context, req api.DeleteFQDNResolverContextConfigRequestObject) (api.DeleteFQDNResolverContextConfigResponseObject, error) {
	if _, err := authorize(ctx, req.OrgId, rbac.PermFQDNResourceManage); err != nil {
		return nil, err
	}
	svc, err := s.fqdnService()
	if err != nil {
		return nil, err
	}
	uid, sys, cause := auditActor(ctx)
	if err := svc.DeleteResolverConfig(ctx, req.OrgId, req.SiteId, req.GatewayId, uid, sys, cause); err != nil {
		return nil, err
	}
	s.notifyFQDNSettingCommitted(ctx, req.OrgId)
	return api.DeleteFQDNResolverContextConfig204Response{}, nil
}
