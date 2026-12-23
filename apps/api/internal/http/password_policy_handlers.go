package http

import (
	"context"
	"errors"

	"github.com/go-chi/chi/v5/middleware"
	"github.com/google/uuid"
	"github.com/tunnexio/tunnex/apps/api/internal/api"
	"github.com/tunnexio/tunnex/apps/api/internal/apierr"
	"github.com/tunnexio/tunnex/apps/api/internal/passwordpolicy"
)

// PWD-POL-1. The deployment-wide password policy: the server administrator reads
// and saves it (D1, D10); anyone reads the rules a form shows (D8).
type passwordPolicyRepository interface {
	Get(context.Context) (passwordpolicy.View, error)
	Save(context.Context, uuid.UUID, passwordpolicy.Update) (passwordpolicy.View, error)
}

func passwordPolicyError(err error) error {
	var known *apierr.Error
	if errors.As(err, &known) {
		return err
	}
	return apierr.New(503, "password_policy_unavailable", "The password policy could not be read. Try again.")
}

func passwordPolicyView(v passwordpolicy.View) api.ServerPasswordPolicy {
	return api.ServerPasswordPolicy{MinLength: v.MinLength, MaxLength: v.MaxLength, RequireLettersAndNumbers: v.RequireLettersAndNumbers, Revision: v.Revision, UpdatedAt: v.UpdatedAt}
}

func (s apiServer) GetPasswordPolicyRules(ctx context.Context, _ api.GetPasswordPolicyRulesRequestObject) (api.GetPasswordPolicyRulesResponseObject, error) {
	if s.passwordPolicy == nil {
		return nil, passwordPolicyError(errors.New("not wired"))
	}
	v, err := s.passwordPolicy.Get(ctx)
	if err != nil {
		return nil, passwordPolicyError(err)
	}
	return api.GetPasswordPolicyRules200JSONResponse{Body: api.PasswordPolicyRules{MinLength: v.MinLength, MaxLength: v.MaxLength, RequireLettersAndNumbers: v.RequireLettersAndNumbers}, Headers: api.GetPasswordPolicyRules200ResponseHeaders{XRequestId: middleware.GetReqID(ctx)}}, nil
}

func (s apiServer) GetServerPasswordPolicy(ctx context.Context, _ api.GetServerPasswordPolicyRequestObject) (api.GetServerPasswordPolicyResponseObject, error) {
	if _, err := requireCPAdmin(ctx); err != nil {
		return nil, err
	}
	if s.passwordPolicy == nil {
		return nil, passwordPolicyError(errors.New("not wired"))
	}
	v, err := s.passwordPolicy.Get(ctx)
	if err != nil {
		return nil, passwordPolicyError(err)
	}
	return api.GetServerPasswordPolicy200JSONResponse{Body: passwordPolicyView(v), Headers: api.GetServerPasswordPolicy200ResponseHeaders{XRequestId: middleware.GetReqID(ctx)}}, nil
}

func (s apiServer) UpdateServerPasswordPolicy(ctx context.Context, req api.UpdateServerPasswordPolicyRequestObject) (api.UpdateServerPasswordPolicyResponseObject, error) {
	p, err := requireCPAdmin(ctx)
	if err != nil {
		return nil, err
	}
	if s.passwordPolicy == nil {
		return nil, passwordPolicyError(errors.New("not wired"))
	}
	if req.Body == nil {
		return nil, apierr.BadRequest("password_policy_invalid", "The password policy is required.")
	}
	v, err := s.passwordPolicy.Save(ctx, p.UserID, passwordpolicy.Update{MinLength: req.Body.MinLength, RequireLettersAndNumbers: req.Body.RequireLettersAndNumbers, Revision: req.Body.Revision})
	if err != nil {
		return nil, passwordPolicyError(err)
	}
	return api.UpdateServerPasswordPolicy200JSONResponse{Body: passwordPolicyView(v), Headers: api.UpdateServerPasswordPolicy200ResponseHeaders{XRequestId: middleware.GetReqID(ctx)}}, nil
}
