package cli

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	mathrand "math/rand/v2"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/tunnexio/tunnex/apps/cli/internal/api"
)

const (
	ManagedRuntimeBinary    = "tunnex-agent-runtime"
	ManagedRuntimeUnit      = "tunnex-agent-runtime.service"
	ManagedRuntimeConfig    = "/etc/wireguard/runtime.conf"
	ManagedRuntimeToken     = "/etc/tunnex-agent/runtime-credential"
	ManagedRuntimeStatePath = "/var/lib/tunnex-agent/runtime-state.json"
)

type ManagedRuntimeState struct {
	Server                     string `json:"server"`
	AppliedRevision            int64  `json:"applied_revision"`
	ClientVersion              string `json:"client_version"`
	WireGuardRevision          int64  `json:"wireguard_revision"`
	WireGuardCandidateRevision int64  `json:"wireguard_candidate_revision,omitempty"`
	WireGuardCandidateApplied  bool   `json:"wireguard_candidate_applied,omitempty"`
}

type ManagedRuntimeOptions struct {
	StatePath             string
	CredentialPath        string
	ConfigPath            string
	ClientVersion         string
	PollWait              int
	Interval              time.Duration
	Backoff               time.Duration
	MaxBackoff            time.Duration
	Jitter                func(time.Duration) time.Duration
	ApplyCommand          func(context.Context, string, string) error
	RotateKeyCommand      func(context.Context, string, string) error
	MCPInventoryEndpoints []string
	MCPProxyListen        string
	MCPProxyUpstream      string
}

func DefaultManagedRuntimeOptions() ManagedRuntimeOptions {
	return ManagedRuntimeOptions{StatePath: ManagedRuntimeStatePath, CredentialPath: ManagedRuntimeToken,
		ConfigPath: ManagedRuntimeConfig, ClientVersion: ManagedRuntimeBinary, PollWait: 30,
		Interval: 30 * time.Second, Backoff: time.Second, MaxBackoff: time.Minute,
		Jitter: boundedRuntimeJitter, ApplyCommand: runWireGuardQuick, MCPProxyListen: "127.0.0.1:17100",
		RotateKeyCommand: runWireGuardKeySwap}
}

func BootstrapManagedAgent(ctx context.Context, server, token, configPath, credentialPath, statePath, clientVersion string) error {
	if server == "" || token == "" || configPath == "" || credentialPath == "" || statePath == "" {
		return errors.New("managed-agent bootstrap requires server, token, and paths")
	}
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	pub := base64.StdEncoding.EncodeToString(key.PublicKey().Bytes())
	client, err := api.NewClientWithResponses(strings.TrimRight(server, "/"))
	if err != nil {
		return err
	}
	resp, err := client.BootstrapAgentWithResponse(ctx, api.AgentBootstrapRequest{BootstrapToken: token, PublicKey: pub})
	if err != nil {
		return err
	}
	if resp.JSON200 == nil || resp.JSON200.RuntimeCredential == "" {
		return fmt.Errorf("managed-agent bootstrap refused (HTTP %d)", resp.StatusCode())
	}
	config := strings.Replace(resp.JSON200.Config, "__TUNNEX_PRIVATE_KEY__", base64.StdEncoding.EncodeToString(key.Bytes()), 1)
	if strings.Contains(config, "__TUNNEX_PRIVATE_KEY__") || !strings.Contains(config, "PrivateKey = ") {
		return errors.New("managed-agent bootstrap returned an invalid config template")
	}
	// Write all three files as one recoverable handoff. A later failure restores
	// pre-existing files and removes only files created by this attempt.
	files := map[string][]byte{
		configPath:     []byte(config),
		credentialPath: []byte(resp.JSON200.RuntimeCredential + "\n"),
		statePath:      mustJSON(ManagedRuntimeState{Server: server, ClientVersion: clientVersion, WireGuardRevision: 1}),
	}
	old := make(map[string][]byte)
	existed := make(map[string]bool)
	for path := range files {
		b, readErr := os.ReadFile(path)
		if readErr == nil {
			old[path], existed[path] = b, true
		} else if !errors.Is(readErr, os.ErrNotExist) {
			return readErr
		}
	}
	for path, contents := range files {
		if err := WriteFileAtomic0600(path, contents); err != nil {
			for restorePath := range files {
				if existed[restorePath] {
					_ = WriteFileAtomic0600(restorePath, old[restorePath])
				} else {
					_ = os.Remove(restorePath)
				}
			}
			return err
		}
	}
	return nil
}

func RunManagedAgent(ctx context.Context, opts ManagedRuntimeOptions) error {
	if opts.StatePath == "" || opts.CredentialPath == "" || opts.ConfigPath == "" {
		return errors.New("managed-agent runtime paths are required")
	}
	if opts.Interval <= 0 || opts.Backoff <= 0 || opts.MaxBackoff < opts.Backoff || opts.PollWait < 0 || opts.PollWait > 60 {
		return errors.New("managed-agent runtime timing is outside bounds")
	}
	if opts.Jitter == nil {
		opts.Jitter = boundedRuntimeJitter
	}
	state, err := loadManagedRuntimeState(opts.StatePath)
	if err != nil {
		return err
	}
	if state.WireGuardRevision == 0 {
		state.WireGuardRevision = 1
	}
	credential, err := loadRuntimeCredential(opts.CredentialPath)
	if err != nil {
		return err
	}
	source, err := newManagedRuntimeSource(state.Server, credential, opts.CredentialPath, opts.ConfigPath,
		opts.StatePath, &state, opts.PollWait, opts.RotateKeyCommand, opts.MCPInventoryEndpoints)
	if err != nil {
		return err
	}
	// What the applier learns about the host's resolver at each apply is what the source reports.
	source.tunnelDNS = &tunnelDNSState{}
	applier := &wireGuardRuntimeApplier{path: opts.ConfigPath, command: opts.ApplyCommand, dns: source.tunnelDNS}
	runtimeApplied := state.AppliedRevision
	runtimeInitialized := state.AppliedRevision > 0
	if state.AppliedRevision > 0 {
		// A durable revision proves the file was last-good, not that a host
		// reboot retained its kernel interface. Restore it before reporting a
		// healthy runtime so traffic never silently follows the native route.
		if err := applier.Restore(ctx); err != nil {
			return fmt.Errorf("restore last-good managed-agent tunnel: %w", err)
		}
		// Request one desired-state reconciliation after restoring. This keeps
		// newly rendered fields (such as exact policy routes) convergent while
		// preserving the restored tunnel during a transient CP outage.
		runtimeApplied = 0
	}
	runtime, err := NewAgentRuntimeAt(source, applier, state.ClientVersion, runtimeApplied, runtimeInitialized)
	if err != nil {
		return err
	}
	proxyErr := make(chan error, 1)
	if opts.MCPProxyListen != "" {
		go func() {
			// The model address is best effort: without it MCP still serves.
			models, _ := aiLoopbackHandler(opts.MCPProxyListen, source.server, source.AICredential, nil)
			proxyErr <- StartManagedLoopback(ctx, opts.MCPProxyListen, models, source.MCPProxyGateway, source.MCPProxyServers, source.MCPProxyUpstream, source.MCPProxyPolicy, func(proxyCtx context.Context) (string, error) {
				return source.MCPProxyAuthorization(proxyCtx, source.currentMCPUpstream())
			}, source.MCPProxyStepUp)
		}()
	}
	backoff := opts.Backoff
	for {
		select {
		case err := <-proxyErr:
			if err != nil && !errors.Is(err, context.Canceled) {
				return err
			}
			return nil
		default:
		}
		outcome, checkErr := runtime.CheckOnce(ctx)
		if runtime.AppliedRevision() != state.AppliedRevision {
			state.AppliedRevision = runtime.AppliedRevision()
			if err := saveManagedRuntimeState(opts.StatePath, state); err != nil {
				return err
			}
		}
		// A terminal credential refusal is a successful offboard only when the
		// data-plane disable completed. Exit cleanly so Restart=on-failure leaves
		// the service inactive; a joined disable error remains nonzero below.
		if checkErr == ErrRuntimeUnauthorized {
			return nil
		}
		if errors.Is(checkErr, ErrRuntimeUnauthorized) {
			return checkErr
		}
		if checkErr != nil || outcome == AgentRuntimeInconclusive {
			delay := opts.Jitter(backoff)
			if delay <= 0 || delay > backoff {
				return errors.New("managed-agent runtime jitter is outside bounds")
			}
			if !sleepContext(ctx, delay) {
				return ctx.Err()
			}
			backoff *= 2
			if backoff > opts.MaxBackoff {
				backoff = opts.MaxBackoff
			}
			continue
		}
		backoff = opts.Backoff
		timer := time.NewTimer(opts.Interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case err := <-proxyErr:
			timer.Stop()
			if err != nil && !errors.Is(err, context.Canceled) {
				return err
			}
			return nil
		case <-timer.C:
		}
	}
}

// boundedRuntimeJitter spreads fleet retries across the upper half of the
// current exponential-backoff window. Keeping a positive lower bound avoids a
// busy retry loop while the upper bound preserves the configured maximum.
func boundedRuntimeJitter(delay time.Duration) time.Duration {
	half := delay / 2
	if half <= 0 {
		return delay
	}
	return half + time.Duration(mathrand.Int64N(int64(delay-half)+1))
}

type managedRuntimeSource struct {
	client           *api.ClientWithResponses
	server           string
	credential       string
	credentialPath   string
	wait             int
	configPath       string
	statePath        string
	state            *ManagedRuntimeState
	rotateKey        func(context.Context, string, string) error
	mcpEndpoints     []string
	mcpUpstream      string
	mcpGatewayURL    string // AI-SEC-2: set => forward MCP to the gateway listener, nothing local
	mcpServers       []MCPProxyServer
	tunnelDNS        *tunnelDNSState // nil (or nothing applied yet) => the report says nothing about DNS
	mcpConfigMu      sync.RWMutex
	mcpTokenMu       sync.Mutex
	mcpToken         string
	mcpTokenEndpoint string
	mcpTokenExpires  time.Time
}

func newManagedRuntimeSource(server, credential, credentialPath, configPath, statePath string,
	state *ManagedRuntimeState, wait int, rotateKey func(context.Context, string, string) error, mcpEndpoints ...[]string) (*managedRuntimeSource, error) {
	var endpoints []string
	if len(mcpEndpoints) > 0 {
		endpoints = mcpEndpoints[0]
	}
	s := &managedRuntimeSource{server: strings.TrimRight(server, "/"), credentialPath: credentialPath,
		configPath: configPath, statePath: statePath, state: state, wait: wait, rotateKey: rotateKey, mcpEndpoints: endpoints}
	if len(endpoints) == 1 {
		s.mcpUpstream = endpoints[0]
	}
	if err := s.setCredential(credential); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *managedRuntimeSource) setCredential(credential string) error {
	client, err := api.NewClientWithResponses(s.server, api.WithRequestEditorFn(func(_ context.Context, req *http.Request) error {
		req.Header.Set("Authorization", "Bearer "+credential)
		return nil
	}))
	if err != nil {
		return err
	}
	s.client = client
	s.credential = credential
	return nil
}

func (s *managedRuntimeSource) Poll(ctx context.Context, applied int64, version string) (ManagedAgentConfig, error) {
	resp, err := s.poll(ctx, applied, version)
	if err != nil {
		return ManagedAgentConfig{}, err
	}
	previousPath := s.credentialPath + ".previous"
	if previous, readErr := loadRuntimeCredential(previousPath); readErr == nil {
		if resp.StatusCode() == http.StatusUnauthorized {
			if err := WriteFileAtomic0600(s.credentialPath, []byte(previous+"\n")); err != nil {
				return ManagedAgentConfig{}, err
			}
			if err := s.setCredential(previous); err != nil {
				return ManagedAgentConfig{}, err
			}
			_ = os.Remove(previousPath)
			_ = os.Remove(s.credentialPath + ".candidate")
			if err := s.cancelLocalWireGuardCandidate(ctx); err != nil {
				return ManagedAgentConfig{}, err
			}
			return ManagedAgentConfig{}, ErrRuntimeUnauthorized
		}
		// A crash can leave .previous durable before the active file switches.
		// Authentication with that previous credential does not prove promotion;
		// keep the prepared candidate so the same server revision can retry.
		// Unknown HTTP outcomes also retain the recovery material.
		if s.credential != previous && (resp.JSON200 != nil || resp.StatusCode() == http.StatusNoContent) {
			_ = os.Remove(previousPath)
			_ = os.Remove(s.credentialPath + ".candidate")
		}
	}
	if resp.JSON200 != nil && resp.JSON200.CredentialRotationRevision != nil {
		resp, err = s.rotateCredential(ctx, applied, version, *resp.JSON200.CredentialRotationRevision)
		if err != nil {
			return ManagedAgentConfig{}, err
		}
	}
	if resp.JSON200 != nil {
		if err := s.reconcileWireGuardRotation(ctx, resp.JSON200); err != nil {
			return ManagedAgentConfig{}, err
		}
	} else if resp.StatusCode() == http.StatusNoContent {
		if err := s.cancelLocalWireGuardCandidate(ctx); err != nil {
			return ManagedAgentConfig{}, err
		}
	}
	if resp.StatusCode() == http.StatusUnauthorized {
		// Suspension/revocation invalidates any uncommitted successor. Discard it
		// and restore any locally switched WireGuard key before F04 cleanly
		// offboards the interface. A later resume must start from the canonical
		// current key, never from a cancelled candidate.
		_ = os.Remove(s.credentialPath + ".candidate")
		if err := s.cancelLocalWireGuardCandidate(ctx); err != nil {
			return ManagedAgentConfig{}, err
		}
		return ManagedAgentConfig{}, ErrRuntimeUnauthorized
	}
	if resp.StatusCode() == http.StatusNoContent {
		return ManagedAgentConfig{Revision: applied}, nil
	}
	if resp.JSON200 == nil {
		return ManagedAgentConfig{}, fmt.Errorf("runtime poll failed with HTTP %d", resp.StatusCode())
	}
	c := resp.JSON200
	s.setMCPUpstream(c.McpUpstream)
	s.setMCPGatewayURL(c.McpGatewayUrl)
	s.setMCPServers(c.McpServers)
	return ManagedAgentConfig{Revision: c.Revision, DeviceID: c.DeviceId.String(), OrgID: c.OrgId.String(), Address: c.Address, GatewayEndpoint: c.GatewayEndpoint, GatewayPublicKey: c.GatewayPublicKey, AllowedIPs: c.AllowedIps, DNS: c.Dns, PersistentKeepalive: c.PersistentKeepalive, MCPUpstream: c.McpUpstream, CredentialRotationRevision: c.CredentialRotationRevision,
		WireGuardCurrentRevision:  c.WireguardCurrentRevision,
		WireGuardRotationRevision: c.WireguardRotationRevision,
		WireGuardRotationState:    wireGuardRotationState(c.WireguardRotationState)}, nil
}

func (s *managedRuntimeSource) setMCPUpstream(upstream *string) {
	s.mcpConfigMu.Lock()
	defer s.mcpConfigMu.Unlock()
	s.mcpUpstream = ""
	s.mcpEndpoints = nil
	if upstream != nil && strings.TrimSpace(*upstream) != "" {
		s.mcpUpstream = strings.TrimSpace(*upstream)
		s.mcpEndpoints = []string{s.mcpUpstream}
	}
}

// setMCPGatewayURL records the gateway MCP listener named by the control plane. Once one is named the
// gateway holds the token for each call, so a token leased earlier for the direct path is dropped here.
func (s *managedRuntimeSource) setMCPGatewayURL(gateway *string) {
	value := ""
	if gateway != nil {
		value = strings.TrimSpace(*gateway)
	}
	s.mcpConfigMu.Lock()
	s.mcpGatewayURL = value
	s.mcpConfigMu.Unlock()
	if value != "" {
		s.mcpTokenMu.Lock()
		s.mcpToken, s.mcpTokenEndpoint, s.mcpTokenExpires = "", "", time.Time{}
		s.mcpTokenMu.Unlock()
	}
}

func (s *managedRuntimeSource) currentMCPGatewayURL() string {
	s.mcpConfigMu.RLock()
	defer s.mcpConfigMu.RUnlock()
	return s.mcpGatewayURL
}

// MCPProxyGateway is the loopback proxy's gateway source: "" keeps the legacy local path.
func (s *managedRuntimeSource) MCPProxyGateway(context.Context) string {
	return s.currentMCPGatewayURL()
}

// setMCPServers records the MCP servers the control plane lists for this agent (AI-UX-1). None listed
// (no server, or a control plane that predates several servers) leaves the proxy forwarding every path
// to the gateway URL as it is.
func (s *managedRuntimeSource) setMCPServers(servers *[]api.ManagedAgentMCPServer) {
	var next []MCPProxyServer
	if servers != nil {
		for _, server := range *servers {
			next = append(next, MCPProxyServer{Name: server.Name, Default: server.Default})
		}
	}
	s.mcpConfigMu.Lock()
	s.mcpServers = next
	s.mcpConfigMu.Unlock()
}

// MCPProxyServers is the loopback proxy's server list: the paths it serves in gateway mode.
func (s *managedRuntimeSource) MCPProxyServers(context.Context) []MCPProxyServer {
	s.mcpConfigMu.RLock()
	defer s.mcpConfigMu.RUnlock()
	return s.mcpServers
}

func (s *managedRuntimeSource) currentMCPUpstream() string {
	s.mcpConfigMu.RLock()
	defer s.mcpConfigMu.RUnlock()
	return s.mcpUpstream
}

func (s *managedRuntimeSource) MCPProxyUpstream(context.Context) (string, error) {
	if upstream := s.currentMCPUpstream(); upstream != "" {
		return upstream, nil
	}
	return "", errors.New("no MCP profile is assigned")
}

func (s *managedRuntimeSource) poll(ctx context.Context, applied int64, version string) (*api.PollAgentRuntimeResponse, error) {
	wgRevision := int64(1)
	if s.state != nil && s.state.WireGuardRevision > 0 {
		wgRevision = s.state.WireGuardRevision
	}
	// AI-SEC-2: this runtime forwards MCP to the gateway listener when the control plane names one. It
	// cannot update itself, so this declaration (not the version string) is the capability signal.
	mcpGateway := true
	// AI-UX-1: this runtime's proxy waits 60 seconds for the gateway's answer (mcpGatewayHeaderTimeout),
	// so the gateway may hold an "Ask first" call while an approver decides. Declared the same way.
	mcpHold := true
	return s.client.PollAgentRuntimeWithResponse(ctx, &api.PollAgentRuntimeParams{AppliedRevision: applied, ClientVersion: version, WaitSeconds: &s.wait, WireguardRevision: &wgRevision, McpGateway: &mcpGateway, McpHold: &mcpHold})
}

func (s *managedRuntimeSource) MCPProxyPolicy(ctx context.Context) (MCPProxyPolicy, error) {
	response, err := s.client.GetRuntimeMCPToolPolicyWithResponse(ctx)
	if err != nil {
		return MCPProxyPolicy{}, err
	}
	if response.StatusCode() == http.StatusUnauthorized {
		return MCPProxyPolicy{}, ErrRuntimeUnauthorized
	}
	if response.JSON200 == nil {
		return MCPProxyPolicy{}, fmt.Errorf("runtime MCP policy failed with HTTP %d", response.StatusCode())
	}
	policy := MCPProxyPolicy{Version: response.JSON200.Version, Rules: make([]MCPProxyRule, 0, len(response.JSON200.Rules))}
	for _, rule := range response.JSON200.Rules {
		proxyRule := MCPProxyRule{Endpoint: rule.Endpoint, ServerName: rule.ServerName, ToolName: rule.ToolName, InputSchemaHash: rule.InputSchemaHash, RateLimitPerMinute: derefInt(rule.RateLimitPerMinute), StepUpRequired: rule.StepUpRequired != nil && *rule.StepUpRequired}
		if rule.ArgumentConstraints != nil {
			proxyRule.Arguments = toMCPProxyArguments(rule.ArgumentConstraints)
		}
		policy.Rules = append(policy.Rules, proxyRule)
	}
	return policy, nil
}

func (s *managedRuntimeSource) MCPProxyStepUp(ctx context.Context, policy MCPProxyPolicy, rule MCPProxyRule, request MCPToolRequest) (bool, error) {
	response, err := s.client.PermitRuntimeMCPToolApprovalWithResponse(ctx, api.RuntimeMCPToolApprovalPermitRequest{PolicyVersion: policy.Version, Endpoint: rule.Endpoint, ServerName: rule.ServerName, ToolName: rule.ToolName, InputSchemaHash: rule.InputSchemaHash, RequestDigest: MCPApprovalDigest(request)})
	if err != nil {
		return false, err
	}
	if response.JSON200 == nil {
		return false, fmt.Errorf("runtime MCP approval failed with HTTP %d", response.StatusCode())
	}
	return response.JSON200.Allowed, nil
}

func derefInt(value *int) int {
	if value == nil {
		return 0
	}
	return *value
}
func toMCPProxyArguments(value *api.MCPArgumentConstraints) *MCPArgumentConstraints {
	if value == nil {
		return nil
	}
	out := &MCPArgumentConstraints{Required: append([]string(nil), value.Required...), Properties: map[string]MCPArgumentConstraint{}}
	for name, c := range value.Properties {
		out.Properties[name] = MCPArgumentConstraint{Type: string(c.Type), Enum: rawValues(c.Enum), MaxLength: c.MaxLength, Minimum: float64Pointer(c.Minimum), Maximum: float64Pointer(c.Maximum)}
	}
	return out
}
func rawValues(values *[]interface{}) []json.RawMessage {
	if values == nil {
		return nil
	}
	out := make([]json.RawMessage, 0, len(*values))
	for _, value := range *values {
		raw, err := json.Marshal(value)
		if err == nil {
			out = append(out, raw)
		}
	}
	return out
}
func float64Pointer(value *float32) *float64 {
	if value == nil {
		return nil
	}
	out := float64(*value)
	return &out
}

// MCPProxyAuthorization retains an OAuth token only in this process's memory.
// A deployment without a connected F13 OAuth trust receives no injected header;
// the upstream may still be a public MCP server. Any obtained token is bound to
// the exact upstream supplied by the proxy configuration.
func (s *managedRuntimeSource) MCPProxyAuthorization(ctx context.Context, endpoint string) (string, error) {
	s.mcpTokenMu.Lock()
	defer s.mcpTokenMu.Unlock()
	if s.mcpTokenEndpoint == endpoint && s.mcpToken != "" && s.mcpTokenExpires.After(time.Now().Add(30*time.Second)) {
		return s.mcpToken, nil
	}
	response, err := s.client.GetRuntimeMCPOAuthLeaseWithResponse(ctx, &api.GetRuntimeMCPOAuthLeaseParams{Endpoint: endpoint})
	if err != nil {
		return "", err
	}
	if response.JSON200 == nil || response.JSON200.AccessToken == nil {
		if response.StatusCode() == http.StatusBadGateway {
			return "", nil // no connected OAuth trust for this upstream: do not inject caller credentials.
		}
		return "", fmt.Errorf("runtime MCP OAuth lease failed with HTTP %d", response.StatusCode())
	}
	s.mcpToken, s.mcpTokenExpires, s.mcpTokenEndpoint = *response.JSON200.AccessToken, response.JSON200.ExpiresAt, endpoint
	return s.mcpToken, nil
}

// AICredential issues the agent's short-lived AI Gateway credential with the
// runtime credential. The control plane refuses it unless the agent has model
// access (AI-UX-2 D6).
func (s *managedRuntimeSource) AICredential(ctx context.Context) (string, time.Time, error) {
	response, err := s.client.IssueAICredentialWithResponse(ctx)
	if err != nil {
		return "", time.Time{}, err
	}
	if response.JSON201 == nil || response.JSON201.Token == "" {
		return "", time.Time{}, fmt.Errorf("AI credential request failed with HTTP %d", response.StatusCode())
	}
	return response.JSON201.Token, response.JSON201.ExpiresAt, nil
}

func wireGuardRotationState(state *api.ManagedAgentConfigWireguardRotationState) *string {
	if state == nil {
		return nil
	}
	v := string(*state)
	return &v
}

func (s *managedRuntimeSource) reconcileWireGuardRotation(ctx context.Context, cfg *api.ManagedAgentConfig) error {
	if s.state == nil || s.statePath == "" || s.configPath == "" {
		return errors.New("managed-agent WireGuard rotation state is unavailable")
	}
	// An older control plane omits the additive field; revision 1 is the legacy
	// current key and preserves rolling-upgrade compatibility.
	if cfg.WireguardCurrentRevision == 0 {
		cfg.WireguardCurrentRevision = 1
	}
	candidatePath := s.configPath + ".candidate-key"
	previousPath := s.configPath + ".previous"
	if s.state.WireGuardCandidateRevision > 0 && cfg.WireguardCurrentRevision == s.state.WireGuardCandidateRevision {
		s.state.WireGuardRevision = cfg.WireguardCurrentRevision
		s.state.WireGuardCandidateRevision = 0
		s.state.WireGuardCandidateApplied = false
		if err := saveManagedRuntimeState(s.statePath, *s.state); err != nil {
			return err
		}
		_ = os.Remove(candidatePath)
		_ = os.Remove(previousPath)
		return nil
	}
	if cfg.WireguardRotationRevision == nil || cfg.WireguardRotationState == nil {
		if s.state.WireGuardCandidateRevision > 0 {
			return s.cancelLocalWireGuardCandidate(ctx)
		}
		s.state.WireGuardRevision = cfg.WireguardCurrentRevision
		_ = os.Remove(candidatePath)
		return saveManagedRuntimeState(s.statePath, *s.state)
	}
	revision := *cfg.WireguardRotationRevision
	state := string(*cfg.WireguardRotationState)
	if state == "requested" {
		privateKey, publicKey, err := loadOrCreateWireGuardCandidate(candidatePath)
		if err != nil {
			return err
		}
		_ = privateKey // plaintext remains in the mode-0600 candidate file
		resp, err := s.client.PrepareAgentRuntimeWireGuardWithResponse(ctx, api.AgentWireGuardCandidate{Revision: revision, PublicKey: publicKey})
		if err != nil {
			return err
		}
		if resp.StatusCode() == http.StatusUnauthorized {
			return ErrRuntimeUnauthorized
		}
		if resp.StatusCode() != http.StatusNoContent {
			return fmt.Errorf("runtime WireGuard prepare failed with HTTP %d", resp.StatusCode())
		}
		return nil
	}
	if state == "prepared" {
		if _, _, err := readWireGuardCandidate(candidatePath); err != nil {
			return fmt.Errorf("prepared WireGuard candidate is not recoverable locally: %w", err)
		}
		return nil
	}
	if state != "staged" {
		return errors.New("runtime WireGuard rotation state is invalid")
	}
	if _, _, err := readWireGuardCandidate(candidatePath); err != nil {
		return fmt.Errorf("staged WireGuard candidate is not recoverable locally: %w", err)
	}
	if s.state.WireGuardCandidateRevision != revision {
		s.state.WireGuardCandidateRevision = revision
		s.state.WireGuardCandidateApplied = false
		if err := saveManagedRuntimeState(s.statePath, *s.state); err != nil {
			s.state.WireGuardCandidateRevision = 0
			return err
		}
	}
	if s.state.WireGuardCandidateApplied {
		return nil
	}
	if err := s.applyLocalWireGuardCandidate(ctx, candidatePath, previousPath); err != nil {
		s.state.WireGuardCandidateRevision = 0
		s.state.WireGuardCandidateApplied = false
		_ = saveManagedRuntimeState(s.statePath, *s.state)
		return err
	}
	s.state.WireGuardCandidateApplied = true
	return saveManagedRuntimeState(s.statePath, *s.state)
}

func loadOrCreateWireGuardCandidate(path string) (string, string, error) {
	privateKey, publicKey, err := readWireGuardCandidate(path)
	if err == nil {
		return privateKey, publicKey, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", "", err
	}
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	privateKey = base64.StdEncoding.EncodeToString(key.Bytes())
	publicKey = base64.StdEncoding.EncodeToString(key.PublicKey().Bytes())
	if err := WriteFileAtomic0600(path, []byte(privateKey+"\n")); err != nil {
		return "", "", err
	}
	return privateKey, publicKey, nil
}

func readWireGuardCandidate(path string) (string, string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", "", err
	}
	privateKey := strings.TrimSpace(string(b))
	raw, err := base64.StdEncoding.DecodeString(privateKey)
	if err != nil || len(raw) != 32 {
		return "", "", errors.New("WireGuard candidate private key is invalid")
	}
	key, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return "", "", err
	}
	return privateKey, base64.StdEncoding.EncodeToString(key.PublicKey().Bytes()), nil
}

func (s *managedRuntimeSource) applyLocalWireGuardCandidate(ctx context.Context, candidatePath, previousPath string) error {
	live, err := os.ReadFile(s.configPath)
	if err != nil {
		return err
	}
	candidate, _, err := readWireGuardCandidate(candidatePath)
	if err != nil {
		return err
	}
	current := live
	if existing, readErr := os.ReadFile(previousPath); readErr == nil {
		current = existing
	} else if !errors.Is(readErr, os.ErrNotExist) {
		return readErr
	} else if err := WriteFileAtomic0600(previousPath, current); err != nil {
		return err
	}
	if configValue(string(current), "PrivateKey") == "" {
		return errors.New("managed-agent config has no local private key")
	}
	next := replaceConfigPrivateKey(string(current), candidate)
	if err := WriteFileAtomic0600(s.configPath, []byte(next)); err != nil {
		return err
	}
	if s.rotateKey == nil {
		return nil
	}
	if err := s.rotateKey(ctx, s.configPath, candidatePath); err != nil {
		if restoreErr := s.restorePreviousWireGuardConfig(ctx, previousPath); restoreErr != nil {
			return errors.Join(err, restoreErr)
		}
		return err
	}
	return nil
}

func (s *managedRuntimeSource) cancelLocalWireGuardCandidate(ctx context.Context) error {
	candidatePath := s.configPath + ".candidate-key"
	previousPath := s.configPath + ".previous"
	if s.state != nil && s.state.WireGuardCandidateRevision > 0 {
		if err := s.restorePreviousWireGuardConfig(ctx, previousPath); err != nil {
			return err
		}
		s.state.WireGuardCandidateRevision = 0
		s.state.WireGuardCandidateApplied = false
		if err := saveManagedRuntimeState(s.statePath, *s.state); err != nil {
			return err
		}
	}
	_ = os.Remove(candidatePath)
	_ = os.Remove(previousPath)
	return nil
}

func (s *managedRuntimeSource) restorePreviousWireGuardConfig(ctx context.Context, previousPath string) error {
	previous, err := os.ReadFile(previousPath)
	if errors.Is(err, os.ErrNotExist) {
		return errors.New("last-good WireGuard config is unavailable")
	}
	if err != nil {
		return err
	}
	if err := WriteFileAtomic0600(s.configPath, previous); err != nil {
		return err
	}
	if s.rotateKey == nil {
		return nil
	}
	privateKey := configValue(string(previous), "PrivateKey")
	if privateKey == "" {
		return errors.New("last-good WireGuard config has no private key")
	}
	restoreKeyPath := s.configPath + ".restore-key"
	if err := WriteFileAtomic0600(restoreKeyPath, []byte(privateKey+"\n")); err != nil {
		return err
	}
	defer os.Remove(restoreKeyPath) //nolint:errcheck
	return s.rotateKey(ctx, s.configPath, restoreKeyPath)
}

func replaceConfigPrivateKey(config, privateKey string) string {
	lines := strings.Split(config, "\n")
	for i, line := range lines {
		name, _, ok := strings.Cut(line, "=")
		if ok && strings.TrimSpace(name) == "PrivateKey" {
			lines[i] = "PrivateKey = " + privateKey
			return strings.Join(lines, "\n")
		}
	}
	return config
}

func (s *managedRuntimeSource) rotateCredential(ctx context.Context, applied int64, version string, revision int64) (*api.PollAgentRuntimeResponse, error) {
	candidatePath := s.credentialPath + ".candidate"
	previousPath := s.credentialPath + ".previous"
	candidate, err := loadRuntimeCredential(candidatePath)
	if errors.Is(err, os.ErrNotExist) {
		raw := make([]byte, 32)
		if _, err := rand.Read(raw); err != nil {
			return nil, err
		}
		candidate = "tnx_runtime_" + base64.RawURLEncoding.EncodeToString(raw)
		if err := WriteFileAtomic0600(candidatePath, []byte(candidate+"\n")); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	hash := sha256.Sum256([]byte(candidate))
	prepared, err := s.client.PrepareAgentRuntimeCredentialWithResponse(ctx, api.AgentCredentialCandidate{Revision: revision, TokenHash: hex.EncodeToString(hash[:])})
	if err != nil {
		return nil, err // candidate file makes the same hash retryable
	}
	if prepared.StatusCode() == http.StatusUnauthorized {
		return nil, ErrRuntimeUnauthorized
	}
	if prepared.StatusCode() != http.StatusNoContent {
		return nil, fmt.Errorf("runtime credential prepare failed with HTTP %d", prepared.StatusCode())
	}
	old := s.credential
	if err := WriteFileAtomic0600(previousPath, []byte(old+"\n")); err != nil {
		return nil, err
	}
	if err := WriteFileAtomic0600(s.credentialPath, []byte(candidate+"\n")); err != nil {
		_ = os.Remove(previousPath)
		return nil, err
	}
	if err := s.setCredential(candidate); err != nil {
		_ = WriteFileAtomic0600(s.credentialPath, []byte(old+"\n"))
		_ = os.Remove(previousPath)
		return nil, err
	}
	resp, err := s.poll(ctx, applied, version)
	if err != nil {
		// Unknown outcome: keep candidate active plus the 0600 previous file.
		// Restart retries candidate authentication without touching the tunnel.
		return nil, err
	}
	if resp.StatusCode() == http.StatusUnauthorized {
		if restoreErr := WriteFileAtomic0600(s.credentialPath, []byte(old+"\n")); restoreErr != nil {
			return nil, restoreErr
		}
		if restoreErr := s.setCredential(old); restoreErr != nil {
			return nil, restoreErr
		}
		_ = os.Remove(previousPath)
		_ = os.Remove(candidatePath)
		return nil, ErrRuntimeUnauthorized
	}
	if resp.JSON200 != nil || resp.StatusCode() == http.StatusNoContent {
		_ = os.Remove(previousPath)
		_ = os.Remove(candidatePath)
	}
	return resp, nil
}

func (s *managedRuntimeSource) Report(ctx context.Context, report AgentRuntimeReport) error {
	code := api.AgentRuntimeReportErrorCode(report.ErrorCode)
	upstream := s.currentMCPUpstream()
	// With a gateway listener named, the gateway observes the MCP server and the agent host has no path
	// to it: no inventory, no OAuth discovery and no token lease from here.
	if upstream != "" && s.currentMCPGatewayURL() == "" {
		report.MCPInventory = observeMCPInventoryAuthorized(ctx, upstream, func(ctx context.Context) (string, error) { return s.MCPProxyAuthorization(ctx, upstream) })
		report.MCPOAuthDiscovery = ObserveMCPOAuthDiscovery(ctx, []string{upstream})
	}
	body := api.AgentRuntimeReport{AppliedRevision: report.AppliedRevision, AttemptedRevision: report.AttemptedRevision, ClientVersion: report.ClientVersion, ErrorCode: code}
	if report.MCPInventory != nil {
		body.McpInventory = &report.MCPInventory
	}
	if report.MCPOAuthDiscovery != nil {
		body.McpOauthDiscovery = &report.MCPOAuthDiscovery
	}
	// Whether the tunnel DNS servers can be written on this host, so the console can say that private DNS
	// names pushed through the tunnel do not resolve here. Nothing is said before the first apply.
	body.TunnelDnsApplied = s.tunnelDNS.applied()
	resp, err := s.client.ReportAgentRuntimeWithResponse(ctx, body)
	if err != nil {
		return err
	}
	if resp.StatusCode() == http.StatusUnauthorized {
		return ErrRuntimeUnauthorized
	}
	if resp.StatusCode() < 200 || resp.StatusCode() >= 300 {
		return fmt.Errorf("runtime report failed with HTTP %d", resp.StatusCode())
	}
	return nil
}

type wireGuardRuntimeApplier struct {
	path    string
	command func(context.Context, string, string) error
	dns     *tunnelDNSState
}

// tunnelDNSState is what the runtime knows about writing DNS servers into the tunnel configuration: unset
// until the first successful apply of this process, then whether the host had resolvconf at the last one.
type tunnelDNSState struct {
	mu    sync.Mutex
	known bool
	value bool
}

func (s *tunnelDNSState) set(applied bool) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.known, s.value = true, applied
	s.mu.Unlock()
}

// applied is nil while nothing is known, so the report leaves the field out.
func (s *tunnelDNSState) applied() *bool {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.known {
		return nil
	}
	value := s.value
	return &value
}

// resolvconfOnPath reports whether wg-quick can apply a DNS line on this host. wg-quick runs resolvconf
// for it and removes the interface again when that fails, so without resolvconf the line must stay out.
func resolvconfOnPath() bool {
	_, err := exec.LookPath("resolvconf")
	return err == nil
}

// Restore re-applies the durable last-good file without rewriting it.
func (a *wireGuardRuntimeApplier) Restore(ctx context.Context) error {
	if a.command == nil {
		return errors.New("managed-agent WireGuard restore command is unavailable")
	}
	return a.command(ctx, a.path, "apply")
}

func (a *wireGuardRuntimeApplier) Apply(ctx context.Context, cfg ManagedAgentConfig) error {
	old, err := os.ReadFile(a.path)
	if err != nil {
		return err
	}
	privateKey := configValue(string(old), "PrivateKey")
	if privateKey == "" {
		return errors.New("managed-agent config has no local private key")
	}
	withDNS := resolvconfOnPath()
	candidate := renderManagedConfig(privateKey, cfg, withDNS)
	if err := WriteFileAtomic0600(a.path, []byte(candidate)); err != nil {
		return err
	}
	if a.command == nil {
		a.dns.set(withDNS)
		return nil
	}
	if err := a.command(ctx, a.path, "apply"); err != nil {
		if restoreErr := WriteFileAtomic0600(a.path, old); restoreErr != nil {
			return errors.Join(err, fmt.Errorf("restore last-good agent config: %w", restoreErr))
		}
		// wg-quick apply is a down/up replacement. A candidate can fail after
		// the old interface has already been removed, so restoring only the
		// file would leave the recorded last-good revision unavailable on the
		// wire. Re-apply the restored bytes before surfacing the candidate
		// failure; a restore failure is joined so the caller cannot report a
		// healthy last-good tunnel that is actually down.
		if restoreErr := a.command(ctx, a.path, "apply"); restoreErr != nil {
			return errors.Join(err, fmt.Errorf("re-apply last-good agent config: %w", restoreErr))
		}
		return err
	}
	a.dns.set(withDNS)
	return nil
}

func (a *wireGuardRuntimeApplier) Disable(ctx context.Context) error {
	if a.command == nil {
		return nil
	}
	return a.command(ctx, a.path, "disable")
}

func runWireGuardQuick(ctx context.Context, path, action string) error {
	if action == "disable" {
		return runWireGuardQuickDown(ctx, path)
	}
	if err := runWireGuardQuickDown(ctx, path); err != nil {
		return err
	}
	return exec.CommandContext(ctx, "wg-quick", "up", path).Run()
}

// runWireGuardKeySwap changes only the live interface private key. The service,
// interface, address, peer, routes, and DNS remain in place during F05.2.
func runWireGuardKeySwap(ctx context.Context, configPath, keyPath string) error {
	name := strings.TrimSuffix(filepath.Base(configPath), filepath.Ext(configPath))
	if name == "" || strings.ContainsAny(name, " /\\") {
		return errors.New("managed-agent WireGuard interface name is invalid")
	}
	return exec.CommandContext(ctx, "wg", "set", name, "private-key", keyPath).Run()
}

func runWireGuardQuickDown(ctx context.Context, path string) error {
	cmd := exec.CommandContext(ctx, "wg-quick", "down", path)
	out, err := cmd.CombinedOutput()
	if err == nil {
		return nil
	}
	message := strings.ToLower(string(out))
	// Only the documented absent-interface forms are idempotent. Command,
	// permission, malformed-config, and other failures stay fatal so revoke
	// cannot report success while a tunnel remains active.
	if strings.Contains(message, "does not exist") || strings.Contains(message, "no such device") || strings.Contains(message, "cannot find device") || strings.Contains(message, "is not up") || strings.Contains(message, "is not a wireguard interface") {
		return nil
	}
	return fmt.Errorf("wg-quick down failed: %w", err)
}

func configValue(config, key string) string {
	for _, line := range strings.Split(config, "\n") {
		name, value, ok := strings.Cut(line, "=")
		if ok && strings.TrimSpace(name) == key {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

// renderManagedConfig writes the tunnel configuration. withDNS is false on a host without resolvconf
// (AI-UX-1): the DNS line is left out there and everything else is the same.
func renderManagedConfig(privateKey string, cfg ManagedAgentConfig, withDNS bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "[Interface]\nPrivateKey = %s\nAddress = %s\n", privateKey, cfg.Address)
	if withDNS && len(cfg.DNS) > 0 {
		fmt.Fprintf(&b, "DNS = %s\n", strings.Join(cfg.DNS, ", "))
	}
	b.WriteString("MTU = 1420\n\n[Peer]\n")
	fmt.Fprintf(&b, "PublicKey = %s\nEndpoint = %s\nAllowedIPs = %s\nPersistentKeepalive = %d\n", cfg.GatewayPublicKey, cfg.GatewayEndpoint, strings.Join(cfg.AllowedIPs, ", "), cfg.PersistentKeepalive)
	return b.String()
}

func loadRuntimeCredential(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	got := strings.TrimSpace(string(b))
	if got == "" || !strings.HasPrefix(got, "tnx_runtime_") {
		return "", errors.New("managed-agent runtime credential is invalid")
	}
	return got, nil
}

func saveManagedRuntimeState(path string, state ManagedRuntimeState) error {
	if state.Server == "" || state.ClientVersion == "" {
		return errors.New("managed-agent runtime state is incomplete")
	}
	if state.WireGuardRevision == 0 {
		state.WireGuardRevision = 1
	}
	if state.WireGuardRevision < 1 || state.WireGuardCandidateRevision < 0 ||
		(state.WireGuardCandidateRevision > 0 && state.WireGuardCandidateRevision <= state.WireGuardRevision) ||
		(state.WireGuardCandidateApplied && state.WireGuardCandidateRevision == 0) {
		return errors.New("managed-agent WireGuard rotation state is invalid")
	}
	return WriteFileAtomic0600(path, mustJSON(state))
}

func loadManagedRuntimeState(path string) (ManagedRuntimeState, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return ManagedRuntimeState{}, err
	}
	var legacy struct {
		Credential *string `json:"credential"`
	}
	if err := json.Unmarshal(b, &legacy); err != nil {
		return ManagedRuntimeState{}, err
	}
	if legacy.Credential != nil {
		return ManagedRuntimeState{}, errors.New("managed-agent runtime state contains an embedded credential")
	}
	var state ManagedRuntimeState
	if err := json.Unmarshal(b, &state); err != nil {
		return ManagedRuntimeState{}, err
	}
	if state.WireGuardRevision == 0 {
		state.WireGuardRevision = 1
	}
	if state.WireGuardRevision < 1 || state.WireGuardCandidateRevision < 0 ||
		(state.WireGuardCandidateRevision > 0 && state.WireGuardCandidateRevision <= state.WireGuardRevision) ||
		(state.WireGuardCandidateApplied && state.WireGuardCandidateRevision == 0) {
		return ManagedRuntimeState{}, errors.New("managed-agent WireGuard rotation state is invalid")
	}
	return state, nil
}

func mustJSON(v any) []byte {
	b, _ := json.MarshalIndent(v, "", "  ")
	return b
}

func sleepContext(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func RuntimeStateDir(path string) string { return filepath.Dir(path) }
