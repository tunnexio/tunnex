package cli

// CLI-ROUTES-1 (docs/CLI-ROUTES-1-decisions.md): `tunnex up` asks the control plane for the device's
// current routes, DNS and gateway every time, keeps the local private key, and applies a change even
// while the tunnel is up. Fake control plane, temporary state, no real interface.

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func upOut(t *testing.T) (string, error) {
	t.Helper()
	var out bytes.Buffer
	err := Up(context.Background(), &out)
	if strings.Contains(out.String(), "PRIVATE-KEY-FIXTURE") || (err != nil && strings.Contains(err.Error(), "PRIVATE-KEY-FIXTURE")) {
		t.Fatalf("the private key was printed: %q %v", out.String(), err)
	}
	return out.String(), err
}

func readConf(t *testing.T, dir string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "tunnex.conf"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func markUp() { _ = os.MkdirAll(filepath.Join(netDir, "tunnex"), 0o755) }

// F28: a range approved after the device was created reaches it on the next `tunnex up`.
func TestUpAppliesNewRangeWhenDown(t *testing.T) {
	f, dir, wg := setupCLI(t)
	if _, err := create(t, DeviceCreateOptions{Name: "laptop"}); err != nil {
		t.Fatal(err)
	}
	f.refreshRanges = []string{"10.160.0.0/24", "10.170.0.0/16"}
	f.refreshDNS = []string{"10.99.0.1"}
	out, err := upOut(t)
	if err != nil {
		t.Fatal(err)
	}
	conf := readConf(t, dir)
	for _, want := range []string{"PrivateKey = PRIVATE-KEY-FIXTURE\n", "10.170.0.0/16", "DNS = 10.99.0.1\n", "Endpoint = gw.example:51820\n"} {
		if !strings.Contains(conf, want) {
			t.Fatalf("config lacks %q:\n%s", want, conf)
		}
	}
	info, _ := os.Stat(filepath.Join(dir, "tunnex.conf"))
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("config mode %v, want 0600", info.Mode().Perm())
	}
	if strings.Join(*wg, ",") != "up tunnex.conf" {
		t.Fatalf("wg = %v", *wg)
	}
	if !strings.Contains(out, "latest") {
		t.Fatalf("out = %q", out)
	}
	calls := strings.Join(f.callList(), "\n")
	if !strings.Contains(calls, "POST /api/v1/organizations/"+orgA+"/devices/"+devID+"/config-refresh") {
		t.Fatalf("no refresh call: %s", calls)
	}
}

// A device that is current is not rewritten (the create-time layout is kept byte for byte).
func TestUpLeavesCurrentConfigAlone(t *testing.T) {
	_, dir, wg := setupCLI(t)
	if _, err := create(t, DeviceCreateOptions{Name: "laptop"}); err != nil {
		t.Fatal(err)
	}
	// Same facts, different order and spacing: still current.
	_ = os.WriteFile(filepath.Join(dir, "tunnex.conf"), []byte(strings.Replace(fakeConfig, "10.99.0.0/24, 10.160.0.0/24", "10.160.0.0/24,10.99.0.0/24", 1)), 0o600)
	before := readConf(t, dir)
	if _, err := upOut(t); err != nil {
		t.Fatal(err)
	}
	if readConf(t, dir) != before {
		t.Fatal("a current config was rewritten")
	}
	if strings.Join(*wg, ",") != "up tunnex.conf" {
		t.Fatalf("wg = %v", *wg)
	}
}

// `tunnex up` while up and current: no "already exists", no restart.
func TestUpWhileUpAndCurrent(t *testing.T) {
	_, _, wg := setupCLI(t)
	if _, err := create(t, DeviceCreateOptions{Name: "laptop"}); err != nil {
		t.Fatal(err)
	}
	markUp()
	out, err := upOut(t)
	if err != nil {
		t.Fatal(err)
	}
	if len(*wg) != 0 || !strings.Contains(out, "already up") || !strings.Contains(out, "current") {
		t.Fatalf("wg = %v out = %q", *wg, out)
	}
}

// `tunnex up` while up and changed: down with the OLD file, then up with the new one.
func TestUpWhileUpAppliesChange(t *testing.T) {
	f, dir, _ := setupCLI(t)
	if _, err := create(t, DeviceCreateOptions{Name: "laptop"}); err != nil {
		t.Fatal(err)
	}
	markUp()
	f.refreshRanges = []string{"10.160.0.0/24", "10.170.0.0/16"}
	var seen []string
	runWgQuick = func(action, path string) error {
		b, _ := os.ReadFile(path)
		seen = append(seen, action+":"+map[bool]string{true: "new", false: "old"}[strings.Contains(string(b), "10.170.0.0/16")])
		return nil
	}
	out, err := upOut(t)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(seen, ",") != "down:old,up:new" {
		t.Fatalf("wg-quick sequence = %v", seen)
	}
	if !strings.Contains(out, "restart") {
		t.Fatalf("out = %q", out)
	}
	if !strings.Contains(readConf(t, dir), "10.170.0.0/16") {
		t.Fatal("new config not saved")
	}
}

// The new config fails to come up: the old one is restored and brought back.
func TestUpWhileUpRestoresOnFailure(t *testing.T) {
	f, dir, _ := setupCLI(t)
	if _, err := create(t, DeviceCreateOptions{Name: "laptop"}); err != nil {
		t.Fatal(err)
	}
	markUp()
	f.refreshRanges = []string{"10.160.0.0/24", "10.170.0.0/16"}
	var seen []string
	runWgQuick = func(action, path string) error {
		b, _ := os.ReadFile(path)
		isNew := strings.Contains(string(b), "10.170.0.0/16")
		seen = append(seen, action+":"+map[bool]string{true: "new", false: "old"}[isNew])
		if action == "up" && isNew {
			return errors.New("RTNETLINK answers: File exists")
		}
		return nil
	}
	_, err := upOut(t)
	if err == nil || !strings.Contains(err.Error(), "previous config") {
		t.Fatalf("err = %v", err)
	}
	if strings.Join(seen, ",") != "down:old,up:new,up:old" {
		t.Fatalf("wg-quick sequence = %v", seen)
	}
	if readConf(t, dir) != fakeConfig {
		t.Fatal("the previous config was not restored")
	}
}

// D6: every reason the refresh cannot be used falls back to the saved config with a warning.
func TestUpFallsBackToSavedConfig(t *testing.T) {
	cases := map[string]struct {
		prep func(t *testing.T, f *fakeCP, dir string)
		want string
	}{
		"control plane down": {func(t *testing.T, f *fakeCP, dir string) {
			c, _ := LoadCredential()
			c.Server = "http://127.0.0.1:1"
			_ = SaveCredential(c)
			m, _ := loadDeviceMeta()
			m.Server = c.Server
			_ = saveDeviceMeta(m)
		}, "could not reach"},
		"server error": {func(t *testing.T, f *fakeCP, dir string) {
			f.refreshStatus, f.refreshCode = http.StatusInternalServerError, "internal"
		}, "saved config"},
		"expired credential": {func(t *testing.T, f *fakeCP, dir string) {
			c, _ := LoadCredential()
			c.ExpiresAt = time.Now().Add(-time.Hour)
			_ = SaveCredential(c)
		}, "tunnex login"},
		"signed out": {func(t *testing.T, f *fakeCP, dir string) { _ = os.Remove(filepath.Join(dir, "credential.json")) }, "tunnex login"},
		"unauthorized": {func(t *testing.T, f *fakeCP, dir string) {
			f.refreshStatus, f.refreshCode = http.StatusUnauthorized, "unauthorized"
		}, "tunnex login"},
		"no device record": {func(t *testing.T, f *fakeCP, dir string) { _ = os.Remove(filepath.Join(dir, "device.json")) }, "--replace"},
		"other server": {func(t *testing.T, f *fakeCP, dir string) {
			m, _ := loadDeviceMeta()
			m.Server = "https://other.example"
			_ = saveDeviceMeta(m)
		}, "other.example"},
		"not refreshable": {func(t *testing.T, f *fakeCP, dir string) {
			f.refreshStatus, f.refreshCode = http.StatusConflict, "device_not_refreshable"
		}, "--replace"},
		"invalid answer": {func(t *testing.T, f *fakeCP, dir string) { f.refreshPeer = "x\nPostUp = rm -rf /" }, "invalid"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f, dir, wg := setupCLI(t)
			if _, err := create(t, DeviceCreateOptions{Name: "laptop"}); err != nil {
				t.Fatal(err)
			}
			tc.prep(t, f, dir)
			out, err := upOut(t)
			if err != nil {
				t.Fatalf("err = %v", err)
			}
			if !strings.Contains(out, tc.want) || !strings.Contains(out, "saved config") {
				t.Fatalf("out = %q, want %q and 'saved config'", out, tc.want)
			}
			if readConf(t, dir) != fakeConfig {
				t.Fatal("the saved config was changed on a fallback")
			}
			if strings.Join(*wg, ",") != "up tunnex.conf" {
				t.Fatalf("wg = %v", *wg)
			}
			if strings.Contains(readConf(t, dir), "PostUp") {
				t.Fatal("a server value injected a wg-quick hook")
			}
		})
	}
}

// Offline while up: warning, the tunnel stays as it is, exit 0.
func TestUpWhileUpOfflineKeepsTunnel(t *testing.T) {
	f, _, wg := setupCLI(t)
	if _, err := create(t, DeviceCreateOptions{Name: "laptop"}); err != nil {
		t.Fatal(err)
	}
	markUp()
	f.refreshStatus, f.refreshCode = http.StatusBadGateway, "bad_gateway"
	out, err := upOut(t)
	if err != nil || len(*wg) != 0 || !strings.Contains(out, "already up") {
		t.Fatalf("err = %v wg = %v out = %q", err, *wg, out)
	}
}

// D6: pending stops before wg-quick with the approval wording.
func TestUpPendingStops(t *testing.T) {
	f, _, wg := setupCLI(t)
	if _, err := create(t, DeviceCreateOptions{Name: "laptop"}); err != nil {
		t.Fatal(err)
	}
	f.refreshStatus, f.refreshCode = http.StatusConflict, "device_pending"
	_, err := upOut(t)
	if err == nil || !strings.Contains(err.Error(), "Approvals") {
		t.Fatalf("err = %v", err)
	}
	if len(*wg) != 0 {
		t.Fatalf("wg-quick ran: %v", *wg)
	}
}

// D6: revoked or removed stops; a running tunnel is brought down.
func TestUpRevokedStopsAndBringsDown(t *testing.T) {
	for _, tc := range []struct {
		status int
		code   string
		want   string
	}{
		{http.StatusConflict, "device_revoked", "revoked"},
		{http.StatusNotFound, "device_not_found", "not found"},
	} {
		f, _, wg := setupCLI(t)
		if _, err := create(t, DeviceCreateOptions{Name: "laptop"}); err != nil {
			t.Fatal(err)
		}
		markUp()
		f.refreshStatus, f.refreshCode = tc.status, tc.code
		_, err := upOut(t)
		if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "--replace") {
			t.Fatalf("%s: err = %v", tc.code, err)
		}
		if strings.Join(*wg, ",") != "down tunnex.conf" {
			t.Fatalf("%s: wg = %v", tc.code, *wg)
		}
	}
}

// D9: status names `tunnex up` as the remedy for a stale config.
func TestStatusStaleNamesUp(t *testing.T) {
	f, _, _ := setupCLI(t)
	if _, err := create(t, DeviceCreateOptions{Name: "laptop"}); err != nil {
		t.Fatal(err)
	}
	markUp()
	f.devices[orgA][0].NeedsReexport = true
	var out bytes.Buffer
	if code := Status(context.Background(), &out); code != 1 || !strings.Contains(out.String(), "run 'tunnex up'") || strings.Contains(out.String(), "--replace") {
		t.Fatalf("%d %q", code, out.String())
	}
}

// Server values are validated before they reach a file wg-quick runs as root.
func TestRenderRejectsUnsafeValues(t *testing.T) {
	good := refreshFacts{Addresses: []string{"10.99.0.7/32"}, Endpoint: "gw.example:51820", PeerPublicKey: fakePeer,
		AllowedIPs: []string{"10.99.0.0/24"}, MTU: 1380, PersistentKeepalive: 25}
	if _, err := renderConfig("K", good); err != nil {
		t.Fatalf("good facts refused: %v", err)
	}
	bad := []func(*refreshFacts){
		func(f *refreshFacts) { f.Endpoint = "gw.example:51820\nPostUp = id" },
		func(f *refreshFacts) { f.Endpoint = "gw.example" },
		func(f *refreshFacts) { f.PeerPublicKey = "PEER" },
		func(f *refreshFacts) { f.AllowedIPs = []string{"10.0.0.0/8\nPostUp = id"} },
		func(f *refreshFacts) { f.DNS = []string{"resolver.example"} },
		func(f *refreshFacts) { f.Addresses = nil },
		func(f *refreshFacts) { f.MTU = 70000 },
		func(f *refreshFacts) { f.PersistentKeepalive = -1 },
	}
	for i, mut := range bad {
		f := good
		f.Addresses = append([]string(nil), good.Addresses...)
		f.AllowedIPs = append([]string(nil), good.AllowedIPs...)
		mut(&f)
		if _, err := renderConfig("K", f); err == nil {
			t.Fatalf("case %d: unsafe facts accepted: %+v", i, f)
		}
	}
}

// D6: a DNS line the new config adds on a host without resolvconf falls back to the saved config.
func TestUpNewDNSWithoutResolvconfFallsBack(t *testing.T) {
	f, dir, wg := setupCLI(t)
	if _, err := create(t, DeviceCreateOptions{Name: "laptop"}); err != nil {
		t.Fatal(err)
	}
	f.refreshDNS = []string{"10.99.0.1"}
	lookPath = func(name string) (string, error) {
		if name == "resolvconf" {
			return "", errors.New("missing")
		}
		return "/usr/bin/" + name, nil
	}
	out, err := upOut(t)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "openresolv") || !strings.Contains(out, "saved config") {
		t.Fatalf("out = %q", out)
	}
	if readConf(t, dir) != fakeConfig || strings.Join(*wg, ",") != "up tunnex.conf" {
		t.Fatalf("wg = %v conf changed = %v", *wg, readConf(t, dir) != fakeConfig)
	}
}

// A full-tunnel answer (all traffic, the public resolver) renders and is accepted.
func TestRenderFullTunnel(t *testing.T) {
	b, err := renderConfig("K", refreshFacts{Addresses: []string{"10.99.0.7/32", "fd00:1::7/128"}, Endpoint: "[2001:db8::1]:51820",
		PeerPublicKey: fakePeer, AllowedIPs: []string{"0.0.0.0/0", "::/0"}, DNS: []string{"1.1.1.1"}, MTU: 1280, PersistentKeepalive: 25})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"AllowedIPs = 0.0.0.0/0, ::/0\n", "DNS = 1.1.1.1\n", "Address = fd00:1::7/128\n", "Endpoint = [2001:db8::1]:51820\n"} {
		if !strings.Contains(string(b), want) {
			t.Fatalf("lacks %q:\n%s", want, b)
		}
	}
}
