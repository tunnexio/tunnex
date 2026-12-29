package cli

// CLI-ROUTES-1 (docs/CLI-ROUTES-1-decisions.md): `tunnex up` asks the control plane for this device's
// current routes, DNS and gateway every time, keeps the private key it already holds, and applies a
// change even while the tunnel is up. The server never sends the key again.

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

// refreshTimeout bounds the control-plane question so an unreachable server never holds up `up`.
var refreshTimeout = 10 * time.Second

// refreshFacts are the mutable facts of a static config, as the server answers them.
type refreshFacts struct {
	Addresses           []string
	Endpoint            string
	PeerPublicKey       string
	AllowedIPs          []string
	DNS                 []string
	MTU                 int
	PersistentKeepalive int
}

// errDeviceGone is a refusal that means this config will never connect again (revoked, removed).
type errDeviceGone struct{ msg string }

func (e errDeviceGone) Error() string { return e.msg }

// Up brings the tunnel up with the device's current config (D5, D7).
func Up(ctx context.Context, out io.Writer) error {
	path, err := activeConfig("up", out)
	if err != nil {
		return err
	}
	if _, err := lookPath("wg-quick"); err != nil {
		return fmt.Errorf("wg-quick not found — %s", wireguardInstallHint())
	}
	saved, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	running := interfaceUp(interfaceName)

	fresh, current, err := refreshedConfig(ctx, saved, out)
	if err != nil {
		var gone errDeviceGone
		if errors.As(err, &gone) && running {
			// A revoked peer carries nothing, and a dead full tunnel would black-hole the host.
			if derr := runWgQuick("down", path); derr != nil {
				return fmt.Errorf("%w (bringing the tunnel down also failed: %v)", err, derr)
			}
			fmt.Fprintln(out, "The tunnel is down.")
		}
		return err
	}
	if fresh != nil {
		// A DNS line the new config adds on a host that cannot apply it must not leave the user worse off
		// than offline: connect with the saved config and say what to install (D6, CLI-UX-1 D8).
		if rerr := checkResolverConfig(fresh); rerr != nil && checkResolverConfig(saved) == nil {
			fmt.Fprintf(out, "warning: the latest config sets DNS for private names, but %v — using the saved config (routes may be out of date).\n",
				strings.TrimPrefix(rerr.Error(), "this device's config sets DNS, and "))
			fresh, current = nil, false
		}
	}
	final := saved
	if fresh != nil {
		final = fresh
	}
	if err := checkResolverConfig(final); err != nil {
		return err
	}

	if !running {
		if fresh != nil {
			if err := WriteFileAtomic0600(path, fresh); err != nil {
				return fmt.Errorf("could not save the new config: %w", err)
			}
			fmt.Fprintln(out, "Applied the latest routes from the control plane.")
		}
		return runWgQuick("up", path)
	}

	if fresh == nil {
		if current {
			fmt.Fprintln(out, "The tunnel is already up and its config is current.")
		} else {
			fmt.Fprintln(out, "The tunnel is already up (with the saved config).")
		}
		return nil
	}
	fmt.Fprintln(out, "Routes changed on the control plane — the tunnel restarts briefly to apply them.")
	// Down with the OLD file, so the DNS it set is torn down by the file that set it.
	if err := runWgQuick("down", path); err != nil {
		return fmt.Errorf("could not bring the tunnel down to apply the new config (it still runs the previous one): %w", err)
	}
	if err := WriteFileAtomic0600(path, fresh); err != nil {
		if uerr := runWgQuick("up", path); uerr != nil {
			return fmt.Errorf("could not save the new config (%v), and the previous one did not come back up: %w", err, uerr)
		}
		return fmt.Errorf("could not save the new config; the previous one is back up: %w", err)
	}
	if err := runWgQuick("up", path); err != nil {
		if werr := WriteFileAtomic0600(path, saved); werr != nil {
			return fmt.Errorf("the new config did not come up (%v) and the previous config could not be restored: %w", err, werr)
		}
		if uerr := runWgQuick("up", path); uerr != nil {
			return fmt.Errorf("the new config did not come up (%v); the previous config was restored but did not come up either: %w", err, uerr)
		}
		return fmt.Errorf("the new config did not come up (%v); the previous config was restored and is up", err)
	}
	return nil
}

// refreshedConfig asks the control plane for the device's current facts. It answers:
//   - (new bytes, true, nil): the config changed; write and apply it;
//   - (nil, true, nil): the saved config is current;
//   - (nil, false, nil): the refresh could not be used; a warning was printed, use the saved config;
//   - (nil, false, err): stop (pending, revoked, removed).
func refreshedConfig(ctx context.Context, saved []byte, out io.Writer) ([]byte, bool, error) {
	fallback := func(format string, args ...any) ([]byte, bool, error) {
		fmt.Fprintf(out, "warning: "+format+" — using the saved config (routes may be out of date).\n", args...)
		return nil, false, nil
	}
	meta, err := loadDeviceMeta()
	if errors.Is(err, os.ErrNotExist) {
		return fallback("this config was created by an older tunnex and names no device, so its routes cannot be refreshed; run 'tunnex device create --name <name> --replace' once")
	}
	if err != nil {
		return fallback("%v", err)
	}
	cred, err := LoadActiveCredential()
	switch {
	case errors.Is(err, ErrNotLoggedIn):
		return fallback("not signed in, so the latest routes cannot be fetched; run 'tunnex login'")
	case errors.Is(err, ErrCredentialExpired):
		return fallback("your sign-in expired, so the latest routes cannot be fetched; run 'tunnex login'")
	case err != nil:
		return fallback("%v", err)
	}
	if meta.Server != "" && strings.TrimRight(meta.Server, "/") != strings.TrimRight(cred.Server, "/") {
		return fallback("this device belongs to %s but you are signed in to %s; sign in to %s to refresh it", meta.Server, cred.Server, meta.Server)
	}
	orgID, err := parseUUID(meta.OrgID)
	if err != nil {
		return fallback("%v", err)
	}
	devID, err := parseUUID(meta.ID)
	if err != nil {
		return fallback("%v", err)
	}
	client, err := NewAuthedClient(cred)
	if err != nil {
		return fallback("%v", err)
	}
	cctx, cancel := context.WithTimeout(ctx, refreshTimeout)
	defer cancel()
	resp, err := client.RefreshDeviceConfigWithResponse(cctx, orgID, devID)
	if err != nil {
		return fallback("could not reach %s", cred.Server)
	}
	code := errorCode(resp.Body)
	switch {
	case resp.StatusCode() == http.StatusOK && resp.JSON200 != nil:
	case resp.StatusCode() == http.StatusNotFound:
		return nil, false, errDeviceGone{fmt.Sprintf("device %q was not found on the server — it was removed. Run 'tunnex device create --name <name> --replace'.", meta.Name)}
	case code == "device_revoked":
		return nil, false, errDeviceGone{fmt.Sprintf("device %q is revoked — this config no longer connects. Run 'tunnex device create --name <name> --replace'.", meta.Name)}
	case code == "device_pending":
		return nil, false, fmt.Errorf("device %q waits for an administrator to approve it (Devices → Approvals). Run 'tunnex up' once it is approved", meta.Name)
	case code == "device_not_refreshable":
		return fallback("this device was created by an older tunnex and cannot refresh its routes; run 'tunnex device create --name <name> --replace' once")
	case resp.StatusCode() == http.StatusUnauthorized || resp.StatusCode() == http.StatusForbidden:
		return fallback("the control plane refused the request (%v); run 'tunnex login'", apiErr(resp.StatusCode(), resp.Body, "refused"))
	default:
		return fallback("the control plane could not answer (%v)", apiErr(resp.StatusCode(), resp.Body, "refresh failed"))
	}

	c := resp.JSON200.Config
	facts := refreshFacts{
		Addresses: c.Addresses, Endpoint: c.Endpoint, PeerPublicKey: c.PeerPublicKey,
		AllowedIPs: c.AllowedIps, DNS: c.Dns, MTU: c.Mtu, PersistentKeepalive: c.PersistentKeepalive,
	}
	if len(facts.Addresses) == 0 && c.Address != "" {
		facts.Addresses = []string{c.Address}
	}
	key := privateKeyOf(saved)
	if key == "" {
		return fallback("the saved config has no private key")
	}
	fresh, err := renderConfig(key, facts)
	if err != nil {
		return fallback("the control plane answered an invalid config (%v)", err)
	}
	if sameConfig(saved, fresh) {
		return nil, true, nil
	}
	return fresh, true, nil
}

func errorCode(body []byte) string {
	var e envelope
	_ = json.Unmarshal(body, &e)
	return e.Error.Code
}

// renderConfig writes the facts around the local key in the layout the server's buildConfig uses. Every
// server value is validated first: wg-quick runs this file as root, so a newline or an unexpected key in
// a value must never become a PostUp hook.
func renderConfig(privateKey string, f refreshFacts) ([]byte, error) {
	if len(f.Addresses) == 0 {
		return nil, errors.New("no interface address")
	}
	for _, a := range f.Addresses {
		if _, err := netip.ParsePrefix(a); err != nil {
			return nil, fmt.Errorf("address %q", a)
		}
	}
	for _, a := range f.AllowedIPs {
		if _, err := netip.ParsePrefix(a); err != nil {
			return nil, fmt.Errorf("allowed range %q", a)
		}
	}
	if len(f.AllowedIPs) == 0 {
		return nil, errors.New("no allowed ranges")
	}
	for _, d := range f.DNS {
		if _, err := netip.ParseAddr(d); err != nil {
			return nil, fmt.Errorf("resolver %q", d)
		}
	}
	host, port, err := net.SplitHostPort(f.Endpoint)
	if err != nil || host == "" || strings.ContainsAny(f.Endpoint, " \t\r\n=#") {
		return nil, fmt.Errorf("endpoint %q", f.Endpoint)
	}
	if p, err := strconv.Atoi(port); err != nil || p < 1 || p > 65535 {
		return nil, fmt.Errorf("endpoint port %q", port)
	}
	if k, err := base64.StdEncoding.DecodeString(f.PeerPublicKey); err != nil || len(k) != 32 {
		return nil, errors.New("gateway public key")
	}
	if f.MTU < 576 || f.MTU > 65535 {
		return nil, fmt.Errorf("MTU %d", f.MTU)
	}
	if f.PersistentKeepalive < 0 || f.PersistentKeepalive > 65535 {
		return nil, fmt.Errorf("keepalive %d", f.PersistentKeepalive)
	}
	var b strings.Builder
	b.WriteString("[Interface]\n")
	b.WriteString("PrivateKey = " + privateKey + "\n")
	for _, a := range f.Addresses {
		b.WriteString("Address = " + a + "\n")
	}
	if len(f.DNS) > 0 {
		b.WriteString("DNS = " + strings.Join(f.DNS, ", ") + "\n")
	}
	fmt.Fprintf(&b, "MTU = %d\n", f.MTU)
	b.WriteString("\n[Peer]\n")
	b.WriteString("PublicKey = " + f.PeerPublicKey + "\n")
	b.WriteString("Endpoint = " + f.Endpoint + "\n")
	b.WriteString("AllowedIPs = " + strings.Join(f.AllowedIPs, ", ") + "\n")
	fmt.Fprintf(&b, "PersistentKeepalive = %d\n", f.PersistentKeepalive)
	return []byte(b.String()), nil
}

// parsedConfig is a config reduced to what decides its behaviour, for comparison by meaning.
type parsedConfig map[string][]string

func parseConfig(b []byte) parsedConfig {
	out := parsedConfig{}
	section := ""
	sc := bufio.NewScanner(strings.NewReader(string(b)))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") {
			section = strings.ToLower(strings.Trim(line, "[]"))
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key := section + "." + strings.ToLower(strings.TrimSpace(k))
		for _, item := range strings.Split(v, ",") {
			if item = strings.TrimSpace(item); item != "" {
				out[key] = append(out[key], item)
			}
		}
	}
	for k := range out {
		slices.Sort(out[k])
	}
	return out
}

// sameConfig compares two configs by meaning: list order and spacing do not count.
func sameConfig(a, b []byte) bool {
	pa, pb := parseConfig(a), parseConfig(b)
	if len(pa) != len(pb) {
		return false
	}
	for k, v := range pa {
		if !slices.Equal(v, pb[k]) {
			return false
		}
	}
	return true
}

// privateKeyOf returns the [Interface] PrivateKey of a saved config (never printed).
func privateKeyOf(b []byte) string {
	if v := parseConfig(b)["interface.privatekey"]; len(v) == 1 {
		return v[0]
	}
	return ""
}
