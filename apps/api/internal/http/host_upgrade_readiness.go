package http

import (
	"context"
	"net/http"
	"sync"
	"time"

	"github.com/go-chi/chi/v5/middleware"

	"github.com/tunnexio/tunnex/apps/api/internal/api"
	"github.com/tunnexio/tunnex/apps/api/internal/apierr"
	"github.com/tunnexio/tunnex/apps/api/internal/policyspec"
	"github.com/tunnexio/tunnex/apps/api/internal/upgradecheck"
)

// maxUpgradeFindings bounds one readiness answer. The rest is counted, not dropped silently.
const maxUpgradeFindings = 400

// GetHostUpgradeReadiness is UPG-UX-1 D1: what the host preflight would stop for, known before the
// administrator is asked for a password. It sorts with the preflight's own code.
func (s apiServer) GetHostUpgradeReadiness(ctx context.Context, _ api.GetHostUpgradeReadinessRequestObject) (api.GetHostUpgradeReadinessResponseObject, error) {
	if _, err := requireCPAdmin(ctx); err != nil {
		return nil, err
	}
	if s.system == nil {
		return nil, apierr.New(http.StatusServiceUnavailable, "upgrade_readiness_unavailable", "Gateway readiness cannot be read right now.")
	}
	rows, err := s.system.ListUpgradeReadinessGateways(ctx)
	if err != nil {
		return nil, err
	}
	orgNames := make(map[[16]byte]string, len(rows))
	gateways := make([]upgradecheck.Gateway, 0, len(rows))
	for _, row := range rows {
		g := upgradecheck.Gateway{ID: row.ID, OrgID: row.OrgID, Name: row.Name, MaxPolicyVersion: int(row.MaxPolicyVersion), AgentVersion: row.AgentVersion, HasRecordedKey: row.HasRecordedKey}
		if row.PolicyReportedAt.Valid {
			at := row.PolicyReportedAt.Time
			g.ReportedAt = &at
		}
		if row.CertNotAfter.Valid {
			at := row.CertNotAfter.Time
			g.CertNotAfter = &at
		}
		gateways = append(gateways, g)
		orgNames[row.OrgID] = row.OrgName
	}
	current := ""
	if status := s.currentReleaseStatus(); status != nil {
		current = status.CurrentVersion
	}
	now := time.Now()
	fleet := upgradecheck.Classify(gateways, now, policyspec.ProtocolVersion, policyspec.SupportedWindow, current)

	body := api.HostUpgradeReadiness{
		Blocked: fleet.Blocked(), TotalGateways: fleet.Total, OldestSupportedPolicyVersion: fleet.OldestAllowed,
		CheckedAt: now.UTC(), Findings: []api.HostUpgradeGatewayFinding{},
	}
	if current != "" {
		body.ControlPlaneVersion = &current
	}
	more := 0
	add := func(kind api.HostUpgradeGatewayFindingKind, blocking bool, list []upgradecheck.Gateway) {
		for _, g := range list {
			if len(body.Findings) >= maxUpgradeFindings {
				more++
				continue
			}
			f := api.HostUpgradeGatewayFinding{Kind: kind, Blocking: blocking, GatewayId: g.ID, GatewayName: g.Name, OrgId: g.OrgID, OrgName: orgNames[g.OrgID]}
			if g.ReportedAt != nil {
				at := g.ReportedAt.UTC()
				f.LastReportedAt = &at
			}
			if g.CertNotAfter != nil && (kind == api.CertificateExpired || kind == api.CertificateExpiredRenewable) {
				at := g.CertNotAfter.UTC()
				f.CertificateExpiredAt = &at
			}
			if g.MaxPolicyVersion > 0 {
				v := g.MaxPolicyVersion
				f.PolicyVersion = &v
			}
			if g.AgentVersion != "" {
				v := g.AgentVersion
				f.AgentVersion = &v
			}
			body.Findings = append(body.Findings, f)
		}
	}
	// Blocking findings first, so a bounded answer never hides what stops the upgrade.
	add(api.CertificateExpired, true, fleet.CertExpired)
	add(api.AgentTooOld, true, fleet.TooOld)
	add(api.NeverReported, true, fleet.NeverReported)
	// UPG-UX-2 D2: a gateway that renews its expired certificate by itself is named and does not block.
	add(api.CertificateExpiredRenewable, false, fleet.CertExpiredRenewable)
	add(api.OtherAgentVersion, false, fleet.OtherAgent)
	add(api.NotReporting, false, notAlreadyBlocking(fleet))
	if more > 0 {
		body.MoreFindings = &more
	}
	return api.GetHostUpgradeReadiness200JSONResponse{Body: body, Headers: api.GetHostUpgradeReadiness200ResponseHeaders{XRequestId: middleware.GetReqID(ctx), CacheControl: "no-store"}}, nil
}

// notAlreadyBlocking leaves out quiet gateways that are already listed for a reason that blocks:
// "has not reported" adds nothing to "its certificate expired" or "has never reported".
func notAlreadyBlocking(fleet upgradecheck.Fleet) []upgradecheck.Gateway {
	listed := map[[16]byte]bool{}
	for _, list := range [][]upgradecheck.Gateway{fleet.CertExpired, fleet.CertExpiredRenewable, fleet.NeverReported} {
		for _, g := range list {
			listed[g.ID] = true
		}
	}
	var out []upgradecheck.Gateway
	for _, g := range fleet.Stale {
		if !listed[g.ID] {
			out = append(out, g)
		}
	}
	return out
}

// upgradeCheckInterval is the least time between two catalog reads made on request.
const upgradeCheckInterval = 30 * time.Second

// upgradeCheckGate serialises on-request catalog reads and remembers the last one.
type upgradeCheckGate struct {
	refresh func(context.Context) error
	now     func() time.Time
	mu      sync.Mutex
	at      time.Time
	failed  bool
}

// read refreshes the catalog unless the last read is newer than the interval. It reports when the
// catalog was last read, whether that read failed, and whether this call made it.
func (g *upgradeCheckGate) read(ctx context.Context) (time.Time, bool, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := time.Now
	if g.now != nil {
		now = g.now
	}
	if !g.at.IsZero() && now().Sub(g.at) < upgradeCheckInterval {
		return g.at, g.failed, false
	}
	readCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	g.failed = g.refresh(readCtx) != nil
	g.at = now()
	return g.at, g.failed, true
}

// CheckForUpgrade is UPG-UX-1 D4: read the signed catalog now instead of waiting for the periodic read.
func (s apiServer) CheckForUpgrade(ctx context.Context, _ api.CheckForUpgradeRequestObject) (api.CheckForUpgradeResponseObject, error) {
	if _, err := requireCPAdmin(ctx); err != nil {
		return nil, err
	}
	if s.upgradeCheck == nil {
		return nil, apierr.New(http.StatusConflict, "update_check_disabled", "Update checks are turned off for this installation.")
	}
	at, failed, fresh := s.upgradeCheck.read(ctx)
	body := api.UpgradeCheckResult{Outcome: api.UpToDate, CheckedAt: at.UTC(), Fresh: fresh}
	status := s.currentReleaseStatus()
	if status != nil && status.CurrentVersion != "" {
		v := status.CurrentVersion
		body.CurrentVersion = &v
	}
	switch {
	case failed:
		body.Outcome = api.Unreachable
	case status != nil && status.Verified && status.Available:
		body.Outcome = api.NewerRelease
		if status.Version != "" {
			v := status.Version
			body.Version = &v
		}
	}
	return api.CheckForUpgrade200JSONResponse{Body: body, Headers: api.CheckForUpgrade200ResponseHeaders{XRequestId: middleware.GetReqID(ctx), CacheControl: "no-store"}}, nil
}
