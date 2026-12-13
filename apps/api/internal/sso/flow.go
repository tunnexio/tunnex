package sso

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
)

// flowState is the per-login server-side state, keyed by the opaque `state`
// value and returned via the callback. Held in Redis with a short TTL.
type flowState struct {
	Next      string    `json:"next,omitempty"`
	Nonce     string    `json:"nonce"`
	Verifier  string    `json:"verifier"` // PKCE code_verifier
	OrgID     uuid.UUID `json:"org_id"`
	Provider  string    `json:"provider"`
	PortalURL string    `json:"portal_url,omitempty"`
	// SSO-SEC-1 D8: the hash of the value only the starting browser holds.
	BrowserHash [32]byte `json:"browser_hash"`
	// Mode is "login", "link" or "test"; Actor is the signed-in account a link flow (SSO-SEC-1 D5) or a
	// test flow (SSO-UX-1 D15) belongs to.
	Mode  string    `json:"mode,omitempty"`
	Actor uuid.UUID `json:"actor,omitempty"`
}

const (
	flowModeLogin = "login"
	flowModeLink  = "link"
	flowModeTest  = "test"
)

// ErrFlowBrowser indicates a callback from a browser other than the one that started the flow.
var ErrFlowBrowser = errors.New("sso flow belongs to another browser")

// ErrFlowNotFound indicates an unknown/expired/replayed state.
var ErrFlowNotFound = errors.New("sso flow not found")

// FlowStore persists in-flight OIDC login state.
type FlowStore struct {
	rdb *redis.Client
	ttl time.Duration
}

// NewFlowStore builds a flow store (10-minute TTL is typical).
func NewFlowStore(rdb *redis.Client, ttl time.Duration) *FlowStore {
	return &FlowStore{rdb: rdb, ttl: ttl}
}

func flowKey(state string) string { return "ssoflow:" + state }

// Save stores the flow state under the opaque state value.
func (f *FlowStore) Save(ctx context.Context, state string, fs flowState) error {
	data, err := json.Marshal(fs)
	if err != nil {
		return err
	}
	return f.rdb.Set(ctx, flowKey(state), data, f.ttl).Err()
}

// Take returns the flow state and deletes it (single use: a replayed state fails). A callback that does
// not carry the starting browser's binding is refused WITHOUT using the flow up, so another browser cannot
// spend the legitimate person's sign-in.
func (f *FlowStore) Take(ctx context.Context, state, browserBinding string) (flowState, error) {
	data, err := f.rdb.Get(ctx, flowKey(state)).Bytes()
	if errors.Is(err, redis.Nil) {
		return flowState{}, ErrFlowNotFound
	}
	if err != nil {
		return flowState{}, err
	}
	var fs flowState
	if err := json.Unmarshal(data, &fs); err != nil {
		return flowState{}, ErrFlowNotFound
	}
	if !validBrowserBinding(fs.BrowserHash, browserBinding) {
		return flowState{}, ErrFlowBrowser
	}
	consumed, err := f.rdb.GetDel(ctx, flowKey(state)).Bytes()
	if err != nil || string(consumed) != string(data) {
		return flowState{}, ErrFlowNotFound
	}
	return fs, nil
}
