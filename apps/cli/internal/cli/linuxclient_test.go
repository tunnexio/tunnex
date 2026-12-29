package cli

// CLI-UX-1 (docs/CLI-UX-1-decisions.md): the Linux command-line client from
// device creation to removal. Every test runs against a fake control plane and
// a temporary state directory; no test touches a real interface.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	orgA  = "11111111-1111-4111-8111-111111111111"
	orgB  = "22222222-2222-4222-8222-222222222222"
	gwA   = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	gwB   = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	gwOld = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
	devID = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
	dev2  = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"
)

const fakePeer = "c2VydmVycHVia2V5MDAwMDAwMDAwMDAwMDAwMDAwMD0="

// fakeConfig is laid out as the server's buildConfig writes a static export.
const fakeConfig = "[Interface]\nPrivateKey = PRIVATE-KEY-FIXTURE\nAddress = 10.99.0.7/32\nMTU = 1380\n\n[Peer]\nPublicKey = " + fakePeer + "\nEndpoint = gw.example:51820\nAllowedIPs = 10.99.0.0/24, 10.160.0.0/24\nPersistentKeepalive = 25\n"

type fakeOrg struct{ ID, Name, Slug string }
type fakeNode struct{ ID, Name, Status string }
type fakeDevice struct {
	ID, Name, NodeID, Status string
	NeedsReexport            bool
}

type fakeCP struct {
	mu            sync.Mutex
	orgs          []fakeOrg
	nodes         map[string][]fakeNode
	devices       map[string][]fakeDevice
	pending       bool
	revokeStatus  int
	createBodies  []map[string]any
	calls         []string
	nextDeviceIDs []string
	atLimit       bool
	// CLI-ROUTES-1: what POST .../config-refresh answers. refreshStatus 0 = 200 with these facts.
	refreshRanges   []string
	refreshDNS      []string
	refreshEndpoint string
	refreshPeer     string
	refreshStatus   int
	refreshCode     string
}

func newFakeCP() *fakeCP {
	return &fakeCP{
		orgs:         []fakeOrg{{orgA, "Acme", "acme"}},
		nodes:        map[string][]fakeNode{orgA: {{gwOld, "old-gw", "revoked"}, {gwA, "gw-a", "active"}}},
		devices:      map[string][]fakeDevice{},
		revokeStatus: http.StatusNoContent,
		// By default the server's facts equal fakeConfig: a fresh device is current.
		refreshRanges:   []string{"10.160.0.0/24"},
		refreshEndpoint: "gw.example:51820",
		refreshPeer:     fakePeer,
		nextDeviceIDs:   []string{devID, dev2, "f1111111-1111-4111-8111-111111111111", "f2222222-2222-4222-8222-222222222222", "f3333333-3333-4333-8333-333333333333"},
	}
}

func (f *fakeCP) record(r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, r.Method+" "+r.URL.Path)
}

func (f *fakeCP) callList() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

func (f *fakeCP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.record(r)
	w.Header().Set("Content-Type", "application/json")
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	// api v1 organizations [org] [collection] [id] [action]
	switch {
	case r.Method == "GET" && len(parts) == 3:
		out := []map[string]any{}
		for _, o := range f.orgs {
			out = append(out, map[string]any{"id": o.ID, "name": o.Name, "slug": o.Slug})
		}
		_ = json.NewEncoder(w).Encode(out)
	case r.Method == "GET" && len(parts) == 5 && parts[4] == "nodes":
		out := []map[string]any{}
		for _, n := range f.nodes[parts[3]] {
			out = append(out, map[string]any{"id": n.ID, "name": n.Name, "status": n.Status})
		}
		_ = json.NewEncoder(w).Encode(out)
	case r.Method == "GET" && len(parts) == 5 && parts[4] == "devices":
		f.mu.Lock()
		out := []map[string]any{}
		for _, d := range f.devices[parts[3]] {
			out = append(out, map[string]any{"id": d.ID, "name": d.Name, "node_id": d.NodeID, "status": d.Status, "needs_reexport": d.NeedsReexport})
		}
		f.mu.Unlock()
		_ = json.NewEncoder(w).Encode(out)
	case r.Method == "POST" && len(parts) == 5 && parts[4] == "devices" && f.atLimit:
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"error":{"code":"device_limit","message":"device limit reached for this user"}}`))
	case r.Method == "POST" && len(parts) == 5 && parts[4] == "devices":
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.mu.Lock()
		f.createBodies = append(f.createBodies, body)
		id := f.nextDeviceIDs[0]
		f.nextDeviceIDs = f.nextDeviceIDs[1:]
		status := "active"
		if f.pending {
			status = "pending"
		}
		f.devices[parts[3]] = append(f.devices[parts[3]], fakeDevice{ID: id, Name: body["name"].(string), NodeID: body["node_id"].(string), Status: status})
		f.mu.Unlock()
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"config":           fakeConfig,
			"pending_approval": f.pending,
			"device":           map[string]any{"id": id, "name": body["name"], "node_id": body["node_id"], "status": status},
		})
	case r.Method == "POST" && len(parts) == 7 && parts[6] == "config-refresh":
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.refreshStatus != 0 {
			w.WriteHeader(f.refreshStatus)
			_, _ = w.Write([]byte(`{"error":{"code":"` + f.refreshCode + `","message":"refused ` + f.refreshCode + `"}}`))
			return
		}
		allowed := append([]string{"10.99.0.0/24"}, f.refreshRanges...)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"device": map[string]any{"id": parts[5], "user_id": orgA, "node_id": gwA, "name": "laptop", "status": "active", "public_key": "x", "created_at": "2026-12-29T00:00:00Z", "full_tunnel": false},
			"config": map[string]any{
				"address": "10.99.0.7/32", "addresses": []string{"10.99.0.7/32"}, "endpoint": f.refreshEndpoint,
				"peer_public_key": f.refreshPeer, "allowed_ips": allowed, "dns": append([]string{}, f.refreshDNS...),
				"mtu": 1380, "persistent_keepalive": 25,
			},
		})
	case r.Method == "POST" && len(parts) == 7 && parts[6] == "revoke":
		if f.revokeStatus != http.StatusNoContent {
			w.WriteHeader(f.revokeStatus)
			_, _ = w.Write([]byte(`{"error":{"code":"internal","message":"boom"}}`))
			return
		}
		f.mu.Lock()
		for i, d := range f.devices[parts[3]] {
			if d.ID == parts[5] {
				f.devices[parts[3]][i].Status = "revoked"
			}
		}
		f.mu.Unlock()
		// Keeps the JSON content type on purpose: a 204 must succeed whatever
		// headers a proxy or middleware adds.
		w.WriteHeader(http.StatusNoContent)
	default:
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":{"code":"not_found","message":"no route"}}`))
	}
}

// setupCLI starts the fake control plane, a signed-in credential and a clean
// state directory, and replaces every host side effect with a recorder.
func setupCLI(t *testing.T) (*fakeCP, string, *[]string) {
	t.Helper()
	f := newFakeCP()
	ts := httptest.NewServer(f)
	t.Cleanup(ts.Close)
	dir := t.TempDir()
	t.Setenv("TUNNEX_STATE_DIR", dir)
	if err := SaveCredential(Credential{Server: ts.URL, Token: "tok", Fingerprint: "fp", ExpiresAt: time.Now().Add(24 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	var wg []string
	restoreHost(t)
	runWgQuick = func(action, path string) error {
		wg = append(wg, action+" "+filepath.Base(path))
		return nil
	}
	lookPath = func(name string) (string, error) { return "/usr/bin/" + name, nil }
	netDir = t.TempDir()
	return f, dir, &wg
}

func restoreHost(t *testing.T) {
	r, l, n, g, u, c, fc, o := runWgQuick, lookPath, netDir, geteuid, lookupUserHome, chown, fchown, osRelease
	t.Cleanup(func() {
		runWgQuick, lookPath, netDir, geteuid, lookupUserHome, chown, fchown, osRelease = r, l, n, g, u, c, fc, o
	})
}

func create(t *testing.T, opts DeviceCreateOptions) (string, error) {
	t.Helper()
	var out bytes.Buffer
	err := CreateDevice(context.Background(), opts, &out)
	return out.String(), err
}

// D1: a CLI device is a static profile and reports its platform.
func TestCreateDeviceIsStaticWithPlatform(t *testing.T) {
	f, dir, _ := setupCLI(t)
	out, err := create(t, DeviceCreateOptions{Name: "laptop"})
	if err != nil {
		t.Fatal(err)
	}
	b := f.createBodies[0]
	if b["provisioning"] != "static" {
		t.Fatalf("provisioning = %v, want static", b["provisioning"])
	}
	if b["platform"] != PlatformName() || b["node_id"] != gwA {
		t.Fatalf("body = %v", b)
	}
	if !strings.Contains(out, `on "gw-a"`) || !strings.Contains(out, "tunnex up") {
		t.Fatalf("out = %q", out)
	}
	conf, err := os.ReadFile(filepath.Join(dir, "tunnex.conf"))
	if err != nil || string(conf) != fakeConfig {
		t.Fatalf("config not saved as tunnex.conf: %v", err)
	}
	meta, err := os.ReadFile(filepath.Join(dir, "device.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(meta), "PRIVATE-KEY") || !strings.Contains(string(meta), devID) {
		t.Fatalf("device.json = %s", meta)
	}
	if st, _ := os.Stat(filepath.Join(dir, "device.json")); st.Mode().Perm() != 0o600 {
		t.Fatalf("device.json mode %v", st.Mode())
	}
}

func TestPlatformName(t *testing.T) {
	for goos, want := range map[string]string{"linux": "linux", "darwin": "macos", "windows": "windows", "freebsd": "other"} {
		if got := platformFor(goos); got != want {
			t.Fatalf("%s -> %s, want %s", goos, got, want)
		}
	}
}

// D2: one eligible gateway is a default; several is a question; none is an error.
func TestCreateDeviceGatewayChoice(t *testing.T) {
	f, _, _ := setupCLI(t)
	f.nodes[orgA] = append(f.nodes[orgA], fakeNode{gwB, "gw-b", "active"})
	_, err := create(t, DeviceCreateOptions{Name: "laptop"})
	if err == nil || !strings.Contains(err.Error(), "--gateway") || !strings.Contains(err.Error(), "gw-a") || !strings.Contains(err.Error(), "gw-b") {
		t.Fatalf("err = %v", err)
	}
	if len(f.createBodies) != 0 {
		t.Fatal("a device was created on a guess")
	}
	if _, err := create(t, DeviceCreateOptions{Name: "laptop", Gateway: "gw-b"}); err != nil {
		t.Fatal(err)
	}
	if f.createBodies[0]["node_id"] != gwB {
		t.Fatalf("node = %v", f.createBodies[0]["node_id"])
	}
}

func TestCreateDeviceGatewayByIDAndRefusals(t *testing.T) {
	f, dir, _ := setupCLI(t)
	if _, err := create(t, DeviceCreateOptions{Name: "laptop", Gateway: "old-gw"}); err == nil || !strings.Contains(err.Error(), "old-gw") {
		t.Fatalf("revoked gateway accepted: %v", err)
	}
	if _, err := create(t, DeviceCreateOptions{Name: "laptop", Gateway: "nope"}); err == nil || !strings.Contains(err.Error(), "gw-a") {
		t.Fatalf("unknown gateway: %v", err)
	}
	if len(f.createBodies) != 0 {
		t.Fatal("created on a refused gateway")
	}
	if _, err := create(t, DeviceCreateOptions{Name: "laptop", Gateway: gwA}); err != nil {
		t.Fatal(err)
	}
	_ = dir
	f.nodes[orgA] = []fakeNode{{gwOld, "old-gw", "revoked"}}
	t.Setenv("TUNNEX_STATE_DIR", t.TempDir())
	if err := SaveCredential(Credential{Server: credServer(t, dir), Token: "tok", Fingerprint: "fp", ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if _, err := create(t, DeviceCreateOptions{Name: "laptop"}); err == nil || !strings.Contains(err.Error(), "no active gateway") {
		t.Fatalf("no gateway: %v", err)
	}
}

func credServer(t *testing.T, dir string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "credential.json"))
	if err != nil {
		t.Fatal(err)
	}
	var c Credential
	_ = json.Unmarshal(b, &c)
	return c.Server
}

func TestCreateDeviceOrgChoice(t *testing.T) {
	f, _, _ := setupCLI(t)
	f.orgs = append(f.orgs, fakeOrg{orgB, "Beta", "beta"})
	f.nodes[orgB] = []fakeNode{{gwB, "gw-b", "active"}}
	if _, err := create(t, DeviceCreateOptions{Name: "laptop"}); err == nil || !strings.Contains(err.Error(), "--org") || !strings.Contains(err.Error(), "Beta") {
		t.Fatalf("err = %v", err)
	}
	for _, sel := range []string{"beta", "Beta", orgB} {
		t.Setenv("TUNNEX_STATE_DIR", t.TempDir())
		_ = SaveCredential(Credential{Server: f.server(t), Token: "tok", Fingerprint: "fp", ExpiresAt: time.Now().Add(time.Hour)})
		if _, err := create(t, DeviceCreateOptions{Name: "laptop", Org: sel}); err != nil {
			t.Fatalf("%s: %v", sel, err)
		}
	}
	if got := f.callList(); !strings.Contains(strings.Join(got, ","), "/organizations/"+orgB+"/devices") {
		t.Fatalf("calls = %v", got)
	}
}

func (f *fakeCP) server(t *testing.T) string {
	t.Helper()
	ts := httptest.NewServer(f)
	t.Cleanup(ts.Close)
	return ts.URL
}

// D5: pending approval is said plainly.
func TestCreateDevicePendingApproval(t *testing.T) {
	f, _, _ := setupCLI(t)
	f.pending = true
	out, err := create(t, DeviceCreateOptions{Name: "laptop"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "waits for an administrator") || !strings.Contains(out, "Devices → Approvals") {
		t.Fatalf("out = %q", out)
	}
}

// D7: an existing config is never silently orphaned.
func TestCreateDeviceRefusesExistingConfig(t *testing.T) {
	f, _, _ := setupCLI(t)
	if _, err := create(t, DeviceCreateOptions{Name: "laptop"}); err != nil {
		t.Fatal(err)
	}
	if _, err := create(t, DeviceCreateOptions{Name: "laptop2"}); err == nil || !strings.Contains(err.Error(), "--replace") {
		t.Fatalf("err = %v", err)
	}
	if len(f.createBodies) != 1 {
		t.Fatal("second device created")
	}
}

func TestCreateDeviceReplaceCreatesSavesThenRevokes(t *testing.T) {
	f, dir, _ := setupCLI(t)
	if _, err := create(t, DeviceCreateOptions{Name: "laptop"}); err != nil {
		t.Fatal(err)
	}
	out, err := create(t, DeviceCreateOptions{Name: "laptop-new", Replace: true})
	if err != nil {
		t.Fatal(err)
	}
	calls := strings.Join(f.callList(), ",")
	iCreate := strings.LastIndex(calls, "POST /api/v1/organizations/"+orgA+"/devices,")
	iRevoke := strings.Index(calls, "/devices/"+devID+"/revoke")
	if iRevoke < 0 || iCreate > iRevoke {
		t.Fatalf("order wrong: %s", calls)
	}
	meta, _ := os.ReadFile(filepath.Join(dir, "device.json"))
	if !strings.Contains(string(meta), dev2) {
		t.Fatalf("device.json not the new device: %s", meta)
	}
	if !strings.Contains(out, "Revoked the previous device") {
		t.Fatalf("out = %q", out)
	}
}

func TestCreateDeviceReplaceRevokeFailureNamesDevice(t *testing.T) {
	f, dir, _ := setupCLI(t)
	if _, err := create(t, DeviceCreateOptions{Name: "laptop"}); err != nil {
		t.Fatal(err)
	}
	f.revokeStatus = http.StatusInternalServerError
	out, err := create(t, DeviceCreateOptions{Name: "laptop-new", Replace: true})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, `revoke "laptop"`) || !strings.Contains(out, "console") {
		t.Fatalf("out = %q", out)
	}
	if meta, _ := os.ReadFile(filepath.Join(dir, "device.json")); !strings.Contains(string(meta), dev2) {
		t.Fatal("new device not recorded")
	}
}

// D3: sudo resolves the invoking user's state directory and gives files back.
func TestStateDirUnderSudo(t *testing.T) {
	restoreHost(t)
	home := t.TempDir()
	t.Setenv("TUNNEX_STATE_DIR", "")
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("HOME", "/root")
	t.Setenv("SUDO_USER", "alice")
	t.Setenv("SUDO_UID", "1000")
	t.Setenv("SUDO_GID", "1000")
	geteuid = func() int { return 0 }
	lookupUserHome = func(name string) (string, error) {
		if name != "alice" {
			return "", errors.New("unknown")
		}
		return home, nil
	}
	var owned []string
	chown = func(path string, uid, gid int) error {
		if uid != 1000 || gid != 1000 {
			t.Fatalf("chown %s to %d:%d", path, uid, gid)
		}
		owned = append(owned, path)
		return nil
	}
	var fileOwned []string
	fchown = func(f *os.File, uid, gid int) error {
		if uid != 1000 || gid != 1000 {
			t.Fatalf("fchown to %d:%d", uid, gid)
		}
		// Set on the open temporary file, before it takes the final name.
		if filepath.Dir(f.Name()) != filepath.Join(home, ".config", "tunnex") {
			t.Fatalf("fchown outside the state dir: %s", f.Name())
		}
		fileOwned = append(fileOwned, f.Name())
		return nil
	}
	dir, err := StateDir()
	if err != nil || dir != filepath.Join(home, ".config", "tunnex") {
		t.Fatalf("dir = %q, %v", dir, err)
	}
	p, _ := ConfigPath()
	if err := WriteFileAtomic0600(p, []byte("x")); err != nil {
		t.Fatal(err)
	}
	if strings.Join(owned, ",") != dir+","+filepath.Dir(dir) || len(fileOwned) != 1 || strings.HasSuffix(fileOwned[0], "tunnex.conf") {
		t.Fatalf("dirs %v, file %v", owned, fileOwned)
	}
	t.Setenv("TUNNEX_STATE_DIR", "/explicit")
	if d, _ := StateDir(); d != "/explicit" {
		t.Fatalf("explicit env lost: %s", d)
	}
	t.Setenv("TUNNEX_STATE_DIR", "")
	geteuid = func() int { return 1000 }
	if d, _ := StateDir(); d != "/root/.config/tunnex" {
		t.Fatalf("non-root used sudo user: %s", d)
	}
}

// D4: the interface is tunnex; an old device.conf migrates when it is safe.
func TestUpMigratesOldConfig(t *testing.T) {
	_, dir, wg := setupCLI(t)
	if err := os.WriteFile(filepath.Join(dir, "device.conf"), []byte(fakeConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WgQuick("up", &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "tunnex.conf")); err != nil {
		t.Fatal("not migrated")
	}
	if _, err := os.Stat(filepath.Join(dir, "device.conf")); !os.IsNotExist(err) {
		t.Fatal("old file left")
	}
	if strings.Join(*wg, ",") != "up tunnex.conf" {
		t.Fatalf("wg = %v", *wg)
	}
}

func TestUpRefusesMigrationWhileOldInterfaceRuns(t *testing.T) {
	_, dir, wg := setupCLI(t)
	_ = os.WriteFile(filepath.Join(dir, "device.conf"), []byte(fakeConfig), 0o600)
	_ = os.MkdirAll(filepath.Join(netDir, "device"), 0o755)
	err := WgQuick("up", &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "tunnex down") {
		t.Fatalf("err = %v", err)
	}
	if err := WgQuick("down", &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if strings.Join(*wg, ",") != "down device.conf" {
		t.Fatalf("wg = %v", *wg)
	}
}

// D8: DNS without a resolver helper stops before wg-quick runs.
func TestUpRefusesDNSWithoutResolvconf(t *testing.T) {
	_, dir, wg := setupCLI(t)
	_ = os.WriteFile(filepath.Join(dir, "tunnex.conf"), []byte(strings.Replace(fakeConfig, "Address = 10.99.0.7/32\n", "Address = 10.99.0.7/32\nDNS = 10.99.0.1\n", 1)), 0o600)
	lookPath = func(name string) (string, error) {
		if name == "resolvconf" {
			return "", errors.New("missing")
		}
		return "/usr/bin/" + name, nil
	}
	err := WgQuick("up", &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "systemd-resolved") || !strings.Contains(err.Error(), "openresolv") {
		t.Fatalf("err = %v", err)
	}
	if len(*wg) != 0 {
		t.Fatal("wg-quick ran")
	}
}

// D9: a missing wg-quick names the install command for this host.
func TestMissingWgQuickNamesPackageManager(t *testing.T) {
	_, dir, _ := setupCLI(t)
	_ = os.WriteFile(filepath.Join(dir, "tunnex.conf"), []byte(fakeConfig), 0o600)
	lookPath = func(string) (string, error) { return "", errors.New("missing") }
	for id, want := range map[string]string{
		"ID=ubuntu\nID_LIKE=debian\n":    "sudo apt install wireguard-tools",
		"ID=fedora\n":                    "sudo dnf install wireguard-tools",
		"ID=arch\n":                      "sudo pacman -S wireguard-tools",
		"ID=alpine\n":                    "sudo apk add wireguard-tools",
		"ID=opensuse-leap\nID_LIKE=suse": "sudo zypper install wireguard-tools",
		"":                               "install wireguard-tools",
	} {
		content := id
		osRelease = func() string { return content }
		err := WgQuick("up", &bytes.Buffer{})
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("%q: err = %v", id, err)
		}
	}
}

// D6: status reports the device as the server sees it, with exit codes.
func TestStatus(t *testing.T) {
	f, _, _ := setupCLI(t)
	if _, err := create(t, DeviceCreateOptions{Name: "laptop"}); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if code := Status(context.Background(), &out); code != 1 || !strings.Contains(out.String(), "laptop") || !strings.Contains(out.String(), "Tunnel: down") {
		t.Fatalf("down: %d %q", code, out.String())
	}
	_ = os.MkdirAll(filepath.Join(netDir, "tunnex"), 0o755)
	out.Reset()
	if code := Status(context.Background(), &out); code != 0 || !strings.Contains(out.String(), "Tunnel: up") || !strings.Contains(out.String(), "active") {
		t.Fatalf("up: %d %q", code, out.String())
	}
	f.devices[orgA][0].NeedsReexport = true
	out.Reset()
	if code := Status(context.Background(), &out); code != 1 || !strings.Contains(out.String(), "changed on the server") || !strings.Contains(out.String(), "tunnex up") {
		t.Fatalf("reexport: %d %q", code, out.String())
	}
	f.devices[orgA][0].NeedsReexport = false
	f.devices[orgA][0].Status = "pending"
	out.Reset()
	if code := Status(context.Background(), &out); code != 1 || !strings.Contains(out.String(), "pending approval") {
		t.Fatalf("pending: %d %q", code, out.String())
	}
	f.devices[orgA] = nil
	out.Reset()
	if code := Status(context.Background(), &out); code != 1 || !strings.Contains(out.String(), "not found") {
		t.Fatalf("missing: %d %q", code, out.String())
	}
}

func TestStatusWithoutMetadata(t *testing.T) {
	_, dir, _ := setupCLI(t)
	_ = os.WriteFile(filepath.Join(dir, "tunnex.conf"), []byte(fakeConfig), 0o600)
	var out bytes.Buffer
	Status(context.Background(), &out)
	if !strings.Contains(out.String(), "created by an older tunnex") {
		t.Fatalf("out = %q", out.String())
	}
	if strings.Contains(out.String(), "PRIVATE-KEY") {
		t.Fatal("status printed the key")
	}
}

// D7: revoke brings the tunnel down, revokes, and forgets local files.
func TestRevokeDevice(t *testing.T) {
	f, dir, wg := setupCLI(t)
	if _, err := create(t, DeviceCreateOptions{Name: "laptop"}); err != nil {
		t.Fatal(err)
	}
	_ = os.MkdirAll(filepath.Join(netDir, "tunnex"), 0o755)
	f.revokeStatus = http.StatusInternalServerError
	if err := RevokeThisDevice(context.Background(), &bytes.Buffer{}); err == nil {
		t.Fatal("server refusal ignored")
	}
	if _, err := os.Stat(filepath.Join(dir, "tunnex.conf")); err != nil {
		t.Fatal("local config removed although the server kept the device")
	}
	f.revokeStatus = http.StatusNoContent
	*wg = nil
	if err := RevokeThisDevice(context.Background(), &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if strings.Join(*wg, ",") != "down tunnex.conf" {
		t.Fatalf("wg = %v", *wg)
	}
	for _, n := range []string{"tunnex.conf", "device.json"} {
		if _, err := os.Stat(filepath.Join(dir, n)); !os.IsNotExist(err) {
			t.Fatalf("%s left", n)
		}
	}
	if f.devices[orgA][0].Status != "revoked" {
		t.Fatal("not revoked on the server")
	}
}

// D11: login server must be https, except loopback for development.
func TestValidateServerURL(t *testing.T) {
	for in, ok := range map[string]bool{
		"https://cp.example.com":   true,
		"https://cp.example.com/":  true,
		"http://127.0.0.1:8080":    true,
		"http://localhost:5173":    true,
		"http://[::1]:8080":        true,
		"http://cp.example.com":    false,
		"cp.example.com":           false,
		"ftp://cp.example.com":     false,
		"https://":                 false,
		"http://localhost.evil.io": false,
	} {
		_, err := ValidateServerURL(in)
		if (err == nil) != ok {
			t.Fatalf("%s: err = %v", in, err)
		}
	}
}

// D12: headless Linux uses the device code.
func TestUseDeviceFlow(t *testing.T) {
	cases := []struct {
		goos, display, wayland string
		flag, want             bool
	}{
		{"linux", "", "", false, true},
		{"linux", ":0", "", false, false},
		{"linux", "", "wayland-0", false, false},
		{"darwin", "", "", false, false},
		{"linux", ":0", "", true, true},
	}
	for _, c := range cases {
		if got := UseDeviceFlow(c.goos, c.display, c.wayland, c.flag); got != c.want {
			t.Fatalf("%+v -> %v", c, got)
		}
	}
}

// D7: replacing under a running tunnel would leave a revoked key looking up.
func TestCreateDeviceReplaceRefusedWhileTunnelUp(t *testing.T) {
	f, _, _ := setupCLI(t)
	if _, err := create(t, DeviceCreateOptions{Name: "laptop"}); err != nil {
		t.Fatal(err)
	}
	_ = os.MkdirAll(filepath.Join(netDir, "tunnex"), 0o755)
	if _, err := create(t, DeviceCreateOptions{Name: "laptop", Replace: true}); err == nil || !strings.Contains(err.Error(), "tunnex down") {
		t.Fatalf("err = %v", err)
	}
	if len(f.createBodies) != 1 {
		t.Fatal("replacement created under a running tunnel")
	}
}

// D7: at the device limit, the replacement cannot be created alongside the old one.
func TestCreateDeviceReplaceAtLimitExplains(t *testing.T) {
	f, dir, _ := setupCLI(t)
	if _, err := create(t, DeviceCreateOptions{Name: "laptop"}); err != nil {
		t.Fatal(err)
	}
	f.atLimit = true
	_, err := create(t, DeviceCreateOptions{Name: "laptop", Replace: true})
	if err == nil || !strings.Contains(err.Error(), "device limit") || !strings.Contains(err.Error(), "tunnex device revoke") {
		t.Fatalf("err = %v", err)
	}
	if meta, _ := os.ReadFile(filepath.Join(dir, "device.json")); !strings.Contains(string(meta), devID) {
		t.Fatal("the existing device record was lost")
	}
}
