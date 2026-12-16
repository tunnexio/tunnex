package devices

import (
	"testing"
	"time"

	"github.com/tunnexio/tunnex/apps/api/internal/licence"
)

// ⛔ LIC-UX-1 — A DEVICE OR AI AGENT IS NEVER REFUSED BECAUSE A LICENCE EXPIRED.
//
// Community has no device or agent limit. Until LIC-UX-1 an expired or lapsed key refused every new device
// (`licence_expired`), so a customer whose trial ended could not add a laptop that a keyless install could.
// An expired licence must never be worse than no licence. Devices and gateways are separate call sites with
// separate services; this file proves the device one.
func TestDeviceCreationIsNeverRefusedForAnExpiredLicence(t *testing.T) {
	now := time.Now()
	for name, svc := range map[string]*Service{
		"no manager":     {},
		"valid starter":  {licence: licence.NewTestManager("starter", now.Add(time.Hour))},
		"expired trial":  {licence: licence.NewTestManager("trial", now.Add(-time.Hour))},
		"expired growth": {licence: licence.NewTestManager("growth", now.Add(-time.Hour))},
		"lapsed starter": {licence: licence.NewTestManager("starter", now.Add(-licence.GracePeriod-time.Hour))},
	} {
		if err := svc.checkNewPrincipalAllowed(); err != nil {
			t.Errorf("⛔ %s: a new device was refused (%v). Community allows unlimited devices and agents", name, err)
		}
	}
}
