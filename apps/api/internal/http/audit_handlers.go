package http

import (
	"context"
	"encoding/json"
	"log/slog"
	"regexp"
	"unicode/utf8"

	"github.com/go-chi/chi/v5/middleware"
	"github.com/google/uuid"
	openapi_types "github.com/oapi-codegen/runtime/types"

	"github.com/tunnexio/tunnex/apps/api/db/sqlc"
	"github.com/tunnexio/tunnex/apps/api/internal/api"
	"github.com/tunnexio/tunnex/apps/api/internal/apierr"
	"github.com/tunnexio/tunnex/apps/api/internal/authctx"
	"github.com/tunnexio/tunnex/apps/api/internal/rbac"
	"github.com/tunnexio/tunnex/apps/api/internal/tenancy"
)

const (
	auditDefaultLimit = 50
	auditMaxLimit     = 100
)

func auditActorScope(p *authctx.Principal, orgID uuid.UUID) *uuid.UUID {
	if p == nil {
		return nil
	}
	// RBAC-1: the organization-wide audit log is audit:view_all (owner, admin, auditor). Everyone else,
	// including AI administration, reads only their own actions.
	if rbac.CanAny(p.RolesIn(orgID), rbac.PermAuditViewAll) {
		return nil
	}
	actor := p.UserID
	return &actor
}

// auditActionPrefix is the only shape an action family filter may take.
var auditActionPrefix = regexp.MustCompile(`^([a-z][a-z0-9_]*\.)+$`)

// ListAuditLogs GET /api/v1/organizations/{orgId}/audit-logs — the org's audit
// feed, filterable + keyset-paginated. READ-ONLY: there is no per-row mutation
// endpoint and DB triggers reject ordinary UPDATE/DELETE. The separate retention
// surface can authorize only expired rows through an exact durable run.
// Gated on PermOrgView — the same read the dashboard's activity slice uses; every
// read is org-scoped (query-lint), so the actor filter can't probe other orgs.
func (s apiServer) ListAuditLogs(ctx context.Context, req api.ListAuditLogsRequestObject) (api.ListAuditLogsResponseObject, error) {
	authorized, err := authorize(ctx, req.OrgId, rbac.PermOrgView)
	if err != nil {
		return nil, err
	}
	principal, _ := authctx.PrincipalFrom(authorized)
	p := req.Params
	f := tenancy.AuditFilter{Limit: auditDefaultLimit, Action: p.Action, From: p.From, To: p.To, CursorTS: p.CursorTs}
	if p.TargetType != nil {
		if !utf8.ValidString(*p.TargetType) || utf8.RuneCountInString(*p.TargetType) < 1 || utf8.RuneCountInString(*p.TargetType) > 100 {
			return nil, apierr.BadRequest("invalid_target_filter", "invalid audit target type")
		}
		f.TargetType = p.TargetType
	}
	if p.ActionPrefix != nil {
		// A literal action family ("vault.", "beam.share."). The pattern admits no LIKE or regex
		// metacharacter, and the query matches with starts_with, so it can never widen (VAULT-UX-2 W1).
		if len(*p.ActionPrefix) > 64 || !auditActionPrefix.MatchString(*p.ActionPrefix) {
			return nil, apierr.BadRequest("invalid_action_filter", "invalid audit action family")
		}
		f.ActionPrefix = p.ActionPrefix
	}
	if p.TargetId != nil {
		target := p.TargetId.String()
		f.TargetID = &target
	}
	if p.Limit != nil {
		lim := *p.Limit
		if lim < 1 {
			lim = 1
		}
		if lim > auditMaxLimit {
			lim = auditMaxLimit
		}
		f.Limit = int32(lim)
	}
	if p.Actor != nil {
		a := uuid.UUID(*p.Actor)
		f.Actor = &a
	}
	// Members retain the audit surface, but it is a self-activity view. Force the
	// actor predicate server-side so filters and cursors can never probe another
	// user's rows or infer their count.
	if scoped := auditActorScope(principal, req.OrgId); scoped != nil {
		f.Actor = scoped
	}
	// A keyset cursor is both halves or neither — a half-cursor is a client bug
	// that would otherwise SILENTLY reset to page 1 (and the row-value comparison
	// against a NULL id would drop rows at the cursor timestamp). Reject it.
	if (p.CursorTs == nil) != (p.CursorId == nil) {
		return nil, apierr.BadRequest("invalid_cursor", "cursor_ts and cursor_id must be provided together")
	}
	if p.CursorId != nil {
		c := uuid.UUID(*p.CursorId)
		f.CursorID = &c
	}
	rows, err := s.orgs.ListAuditLogs(ctx, req.OrgId, f)
	if err != nil {
		return nil, err
	}
	names := s.auditTargetNames(ctx, &req.OrgId, rows)
	out := make([]api.AuditLogEntry, 0, len(rows))
	for _, r := range rows {
		out = append(out, withAuditTargetName(toAuditLogEntry(r), names))
	}
	return api.ListAuditLogs200JSONResponse{
		Body:    out,
		Headers: api.ListAuditLogs200ResponseHeaders{XRequestId: middleware.GetReqID(ctx)},
	}, nil
}

// ListDeploymentAuditLogs GET /api/v1/admin/audit-logs — the audit rows that belong to no organization
// (OBS-SEC-1 D2). Deployment administrators only: the rows concern every tenant, so no organization role
// admits a reader. Read-only, same filters and keyset as the organization feed.
func (s apiServer) ListDeploymentAuditLogs(ctx context.Context, req api.ListDeploymentAuditLogsRequestObject) (api.ListDeploymentAuditLogsResponseObject, error) {
	if _, err := requireCPAdmin(ctx); err != nil {
		return nil, err
	}
	p := req.Params
	f := tenancy.AuditFilter{Limit: auditDefaultLimit, Action: p.Action, From: p.From, To: p.To, CursorTS: p.CursorTs}
	if p.TargetType != nil {
		if !utf8.ValidString(*p.TargetType) || utf8.RuneCountInString(*p.TargetType) < 1 || utf8.RuneCountInString(*p.TargetType) > 100 {
			return nil, apierr.BadRequest("invalid_target_filter", "invalid audit target type")
		}
		f.TargetType = p.TargetType
	}
	if p.ActionPrefix != nil {
		if len(*p.ActionPrefix) > 64 || !auditActionPrefix.MatchString(*p.ActionPrefix) {
			return nil, apierr.BadRequest("invalid_action_filter", "invalid audit action family")
		}
		f.ActionPrefix = p.ActionPrefix
	}
	if p.TargetId != nil {
		target := p.TargetId.String()
		f.TargetID = &target
	}
	if p.Limit != nil {
		f.Limit = int32(min(max(*p.Limit, 1), auditMaxLimit))
	}
	if p.Actor != nil {
		a := uuid.UUID(*p.Actor)
		f.Actor = &a
	}
	if (p.CursorTs == nil) != (p.CursorId == nil) {
		return nil, apierr.BadRequest("invalid_cursor", "cursor_ts and cursor_id must be provided together")
	}
	if p.CursorId != nil {
		c := uuid.UUID(*p.CursorId)
		f.CursorID = &c
	}
	rows, err := s.orgs.ListDeploymentAuditLogs(ctx, f)
	if err != nil {
		return nil, err
	}
	// The actors of this feed are on no one organization's roster, so the feed names them itself. An
	// account that no longer exists keeps its id and gets no name.
	emails := map[uuid.UUID]string{}
	names := s.auditTargetNames(ctx, nil, rows)
	out := make([]api.AuditLogEntry, 0, len(rows))
	for _, r := range rows {
		e := withAuditTargetName(toAuditLogEntry(r), names)
		if r.ActorUserID.Valid && s.system != nil {
			id := uuid.UUID(r.ActorUserID.Bytes)
			email, known := emails[id]
			if !known {
				if u, uerr := s.system.GetUserByID(ctx, id); uerr == nil {
					email = u.Email
				}
				emails[id] = email
			}
			if email != "" {
				e.ActorEmail = &email
			}
		}
		out = append(out, e)
	}
	return api.ListDeploymentAuditLogs200JSONResponse{
		Body:    out,
		Headers: api.ListDeploymentAuditLogs200ResponseHeaders{XRequestId: middleware.GetReqID(ctx)},
	}, nil
}

// auditTargetNames resolves today's names for one page (OBS-UX-1 D6). Names are a reading aid: when
// they cannot be read the page is still served, with ids.
func (s apiServer) auditTargetNames(ctx context.Context, orgID *uuid.UUID, rows []sqlc.AuditLog) map[string]string {
	names, err := s.orgs.AuditTargetNames(ctx, orgID, rows)
	if err != nil {
		slog.WarnContext(ctx, "audit target names unavailable", "error", err)
		return nil
	}
	return names
}

func withAuditTargetName(e api.AuditLogEntry, names map[string]string) api.AuditLogEntry {
	if e.TargetType == nil || e.TargetId == nil {
		return e
	}
	if name, ok := names[tenancy.AuditTargetKey(*e.TargetType, *e.TargetId)]; ok && name != "" {
		e.TargetName = &name
	}
	return e
}

func toAuditLogEntry(a sqlc.AuditLog) api.AuditLogEntry {
	e := api.AuditLogEntry{
		Id:         a.ID,
		CreatedAt:  a.CreatedAt,
		Action:     a.Action,
		TargetType: a.TargetType,
		TargetId:   a.TargetID,
		Details:    map[string]any{},
	}
	if a.ActorUserID.Valid {
		id := openapi_types.UUID(uuid.UUID(a.ActorUserID.Bytes))
		e.ActorId = &id
	}
	// A system/service-initiated event names its actor here (e.g. "idp-sync") instead of an
	// actor_id — so a compliance reader can attribute the action (S7.5.2).
	if a.ActorSystem != nil {
		e.ActorSystem = a.ActorSystem
	}
	// details is the event metadata — secret-free by construction (the write side
	// never puts secret material in it). Rendered as-is; malformed JSON degrades
	// to an empty object rather than failing the whole page.
	if len(a.Metadata) > 0 {
		_ = json.Unmarshal(a.Metadata, &e.Details)
	}
	return e
}
