// Package upgradecheck sorts the gateway fleet into what an upgrade must stop for and what it
// should only mention. The host preflight (cmd/preflight) and the console's readiness answer
// (UPG-UX-1 D1) both use it, so the two cannot disagree about a gateway.
package upgradecheck

import (
	"regexp"
	"time"

	"github.com/google/uuid"
)

// StaleAfter is when "it reported" stops being a statement about now. It changes wording only.
const StaleAfter = time.Hour

// Gateway is what is known about one enrolled, unrevoked gateway.
type Gateway struct {
	ID               uuid.UUID
	OrgID            uuid.UUID
	Name             string
	MaxPolicyVersion int
	ReportedAt       *time.Time
	CertNotAfter     *time.Time
	AgentVersion     string
}

// Fleet is the sorted result. One gateway can be in more than one list.
type Fleet struct {
	Total         int
	OldestAllowed int
	CertExpired   []Gateway
	TooOld        []Gateway
	NeverReported []Gateway
	Stale         []Gateway
	OtherAgent    []Gateway
}

// Blocked reports whether the host preflight would refuse this fleet.
func (f Fleet) Blocked() bool {
	return len(f.CertExpired) > 0 || len(f.TooOld) > 0 || len(f.NeverReported) > 0
}

var releaseVersion = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+$`)

// IsReleaseVersion reports whether v is a published release version.
func IsReleaseVersion(v string) bool { return releaseVersion.MatchString(v) }

// Classify sorts gateways. protocol is the control plane's policy protocol version and window the
// number of versions it serves. current is the control plane's release version; when it or a
// gateway's agent version is not a release version, that gateway is not listed under OtherAgent.
func Classify(gateways []Gateway, now time.Time, protocol, window int, current string) Fleet {
	f := Fleet{Total: len(gateways), OldestAllowed: protocol - window + 1}
	for _, g := range gateways {
		if g.CertNotAfter != nil && g.CertNotAfter.Before(now) {
			f.CertExpired = append(f.CertExpired, g)
		}
		switch {
		case g.MaxPolicyVersion == 0:
			f.NeverReported = append(f.NeverReported, g)
		case g.MaxPolicyVersion < f.OldestAllowed:
			f.TooOld = append(f.TooOld, g)
		}
		if g.ReportedAt == nil || now.Sub(*g.ReportedAt) > StaleAfter {
			f.Stale = append(f.Stale, g)
		}
		if IsReleaseVersion(current) && IsReleaseVersion(g.AgentVersion) && g.AgentVersion != current {
			f.OtherAgent = append(f.OtherAgent, g)
		}
	}
	return f
}
