package http

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/tunnexio/tunnex/apps/api/internal/api"
	"github.com/tunnexio/tunnex/apps/api/internal/authctx"
	"github.com/tunnexio/tunnex/apps/api/internal/passwordpolicy"
)

type passwordPolicyStub struct {
	calls   int
	saved   passwordpolicy.Update
	actor   uuid.UUID
	failure error
}

func (s *passwordPolicyStub) Get(context.Context) (passwordpolicy.View, error) {
	s.calls++
	return passwordpolicy.View{MinLength: 16, MaxLength: 128, RequireLettersAndNumbers: true, Revision: 3}, s.failure
}
func (s *passwordPolicyStub) Save(_ context.Context, actor uuid.UUID, in passwordpolicy.Update) (passwordpolicy.View, error) {
	s.calls++
	s.actor, s.saved = actor, in
	return passwordpolicy.View{MinLength: in.MinLength, MaxLength: 128, RequireLettersAndNumbers: in.RequireLettersAndNumbers, Revision: in.Revision + 1}, s.failure
}

// PWD-POL-1 D1: only a verified server administrator past the forced change reads or saves the policy.
func TestPasswordPolicyRequiresVerifiedServerAdministrator(t *testing.T) {
	for _, p := range []*authctx.Principal{nil, {UserID: uuid.New(), EmailVerified: true, Roles: map[uuid.UUID]string{uuid.New(): "owner"}}, {UserID: uuid.New(), CPAdmin: true}, {UserID: uuid.New(), CPAdmin: true, EmailVerified: true, MustChangePassword: true}} {
		ctx := context.Background()
		if p != nil {
			ctx = authctx.WithPrincipal(ctx, p)
		}
		stub := &passwordPolicyStub{}
		server := apiServer{passwordPolicy: stub}
		if _, e := server.GetServerPasswordPolicy(ctx, api.GetServerPasswordPolicyRequestObject{}); e == nil {
			t.Fatal("read permission bypass")
		}
		if _, e := server.UpdateServerPasswordPolicy(ctx, api.UpdateServerPasswordPolicyRequestObject{Body: &api.ServerPasswordPolicyInput{MinLength: 20}}); e == nil {
			t.Fatal("write permission bypass")
		}
		if stub.calls != 0 {
			t.Fatal("unauthorized repository access")
		}
	}
}

func TestPasswordPolicySaveAndPublicRules(t *testing.T) {
	admin := &authctx.Principal{UserID: uuid.New(), EmailVerified: true, CPAdmin: true}
	stub := &passwordPolicyStub{}
	server := apiServer{passwordPolicy: stub}
	res, err := server.UpdateServerPasswordPolicy(authctx.WithPrincipal(context.Background(), admin), api.UpdateServerPasswordPolicyRequestObject{Body: &api.ServerPasswordPolicyInput{MinLength: 20, RequireLettersAndNumbers: true, Revision: 3}})
	if err != nil {
		t.Fatal(err)
	}
	if stub.actor != admin.UserID || stub.saved.MinLength != 20 || !stub.saved.RequireLettersAndNumbers || stub.saved.Revision != 3 {
		t.Fatalf("saved %+v by %v", stub.saved, stub.actor)
	}
	if b := res.(api.UpdateServerPasswordPolicy200JSONResponse).Body; b.Revision != 4 || b.MinLength != 20 {
		t.Fatalf("response %+v", b)
	}

	// D8: the rules need no session and carry only lengths and the switch.
	rules, err := server.GetPasswordPolicyRules(context.Background(), api.GetPasswordPolicyRulesRequestObject{})
	if err != nil {
		t.Fatal(err)
	}
	if b := rules.(api.GetPasswordPolicyRules200JSONResponse).Body; b.MinLength != 16 || b.MaxLength != 128 || !b.RequireLettersAndNumbers {
		t.Fatalf("rules %+v", b)
	}

	stub.failure = errors.New("pq: connection refused to 10.0.0.5")
	if _, err := server.GetPasswordPolicyRules(context.Background(), api.GetPasswordPolicyRulesRequestObject{}); err == nil || err.Error() == stub.failure.Error() {
		t.Fatalf("raw read error escaped: %v", err)
	}
}
