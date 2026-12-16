package bootstrap

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// SMOKE-FIX-1 F18: the listener unit survives a reboot on Ubuntu 24.04, where nothing else creates
// /run/sshd, and keeps retrying instead of giving up after a burst of failures. The golden file is the
// exact unit a server receives.
func TestListenerUnitGolden(t *testing.T) {
	m := regexp.MustCompile(`(?s)def unit_text\(\):.*?return f'''(.*?)'''`).FindStringSubmatch(Helper)
	if m == nil {
		t.Fatal("unit_text not found in helper.py")
	}
	marker := regexp.MustCompile(`(?m)^MARKER = '([^']+)'`).FindStringSubmatch(Helper)
	root := regexp.MustCompile(`(?m)^ROOT = Path\('([^']+)'\)`).FindStringSubmatch(Helper)
	if marker == nil || root == nil {
		t.Fatal("MARKER or ROOT not found")
	}
	got := strings.NewReplacer("{MARKER}", marker[1], "{ROOT}", root[1]).Replace(m[1])
	want, err := os.ReadFile(filepath.Join("testdata", "tunnex-browser-sshd.service.golden"))
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		t.Fatalf("unit differs from golden:\n%s", got)
	}
	for _, forbidden := range []string{"RuntimeDirectory=sshd", "After=network.target\n"} {
		if strings.Contains(got, forbidden) {
			t.Fatalf("unit contains %q", forbidden)
		}
	}
	// The init path and the re-run path both write this one unit; no second copy of it may drift.
	if strings.Count(Helper, "ExecStart=/usr/sbin/sshd") != 1 || !strings.Contains(Helper, "write(UNIT, unit_text())") || !strings.Contains(Helper, "ensure_unit()") {
		t.Fatal("the unit is written from more than one place, or a re-run does not refresh it")
	}
}

// The console downloads the same helper the gateway delivers.
func TestWebHelperCopyMatches(t *testing.T) {
	web, err := os.ReadFile(filepath.Join("..", "..", "..", "apps", "web", "public", "tunnex-browser-ssh.py"))
	if err != nil {
		t.Skip("web copy not present in this checkout")
	}
	if string(web) != Helper {
		t.Fatal("apps/web/public/tunnex-browser-ssh.py differs from bootstrap/helper.py")
	}
}
