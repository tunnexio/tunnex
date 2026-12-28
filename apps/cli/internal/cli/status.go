package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strings"

	"github.com/google/uuid"
	openapi_types "github.com/oapi-codegen/runtime/types"
)

func parseUUID(s string) (openapi_types.UUID, error) {
	id, err := uuid.Parse(s)
	if err != nil {
		return openapi_types.UUID{}, fmt.Errorf("invalid id %q in the device record", s)
	}
	return id, nil
}

// Status prints what this machine holds and what the server says about it
// (CLI-UX-1 D6). It returns 0 only when the device is active, current and the
// tunnel is up, so scripts can rely on the exit code. It never prints keys.
func Status(ctx context.Context, out io.Writer) int {
	healthy := true
	cred, err := LoadCredential()
	switch {
	case errors.Is(err, ErrNotLoggedIn):
		fmt.Fprintln(out, "Signed in: no — run 'tunnex login'")
		healthy = false
	case err != nil:
		fmt.Fprintf(out, "Signed in: unknown (%v)\n", err)
		healthy = false
	default:
		fmt.Fprintf(out, "Signed in: %s (credential expires %s)\n", cred.Server, cred.ExpiresAt.Format("2006-01-02"))
	}

	_, holds, err := existingDevice()
	if err != nil {
		fmt.Fprintf(out, "Device: unknown (%v)\n", err)
		return 1
	}
	meta, merr := loadDeviceMeta()
	switch {
	case !holds:
		fmt.Fprintln(out, "Device: none on this machine — run 'tunnex device create --name <name>'")
		return 1
	case errors.Is(merr, os.ErrNotExist):
		fmt.Fprintln(out, "Device: a config created by an older tunnex; its device is not recorded here. Check it in the console (Devices).")
		healthy = false
	case merr != nil:
		fmt.Fprintf(out, "Device: unknown (%v)\n", merr)
		healthy = false
	default:
		fmt.Fprintf(out, "Device: %s · organization %s · gateway %s\n", meta.Name, meta.OrgName, meta.Gateway)
		if cred.Token != "" {
			if !reportServerState(ctx, cred, meta, out) {
				healthy = false
			}
		}
	}

	if interfaceUp(interfaceName) || interfaceUp(legacyInterfaceName) {
		fmt.Fprintln(out, "Tunnel: up")
	} else {
		fmt.Fprintln(out, "Tunnel: down — run 'tunnex up'")
		healthy = false
	}
	if healthy {
		return 0
	}
	return 1
}

func reportServerState(ctx context.Context, cred Credential, meta DeviceMeta, out io.Writer) bool {
	if _, err := LoadActiveCredential(); err != nil {
		fmt.Fprintf(out, "Status: unknown (%s)\n", ExpiredCredentialLine)
		return false
	}
	client, err := NewAuthedClient(cred)
	if err != nil {
		fmt.Fprintf(out, "Status: unknown (%v)\n", err)
		return false
	}
	orgID, err := parseUUID(meta.OrgID)
	if err != nil {
		fmt.Fprintf(out, "Status: unknown (%v)\n", err)
		return false
	}
	resp, err := client.ListDevicesWithResponse(ctx, orgID)
	if err != nil {
		fmt.Fprintf(out, "Status: unknown (could not reach %s)\n", cred.Server)
		return false
	}
	if resp.JSON200 == nil {
		fmt.Fprintf(out, "Status: unknown (%v)\n", apiErr(resp.StatusCode(), resp.Body, "could not list devices"))
		return false
	}
	for _, d := range *resp.JSON200 {
		if d.Id.String() != meta.ID {
			continue
		}
		switch d.Status {
		case "active":
			if d.NeedsReexport != nil && *d.NeedsReexport {
				// CLI-ROUTES-1 D9: `tunnex up` fetches and applies the current routes.
				fmt.Fprintln(out, "Status: active · Routes or gateway changed on the server since this config was issued — run 'tunnex up' to apply them.")
				return false
			}
			fmt.Fprintln(out, "Status: active")
			return true
		case "pending":
			fmt.Fprintln(out, "Status: pending approval — an administrator approves it in Devices → Approvals")
		case "revoked":
			fmt.Fprintln(out, "Status: revoked — this config no longer connects. Run 'tunnex device create --name <name> --replace'.")
		default:
			fmt.Fprintf(out, "Status: %s\n", d.Status)
		}
		return false
	}
	fmt.Fprintln(out, "Status: not found on the server — it was removed. Run 'tunnex device create --name <name> --replace'.")
	return false
}

// ValidateServerURL accepts https, or http only to a loopback host for local
// development (CLI-UX-1 D11): the sign-in exchanges a bearer credential.
func ValidateServerURL(raw string) (string, error) {
	s := strings.TrimRight(strings.TrimSpace(raw), "/")
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || u.Hostname() == "" {
		return "", fmt.Errorf("invalid server %q — use https://your-control-plane", raw)
	}
	switch u.Scheme {
	case "https":
		return s, nil
	case "http":
		host := u.Hostname()
		if host == "localhost" {
			return s, nil
		}
		if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
			return s, nil
		}
		return "", fmt.Errorf("refusing plain http for %q — the sign-in sends a credential; use https://", raw)
	}
	return "", fmt.Errorf("invalid server %q — use https://your-control-plane", raw)
}

// UseDeviceFlow picks the device-code sign-in on a Linux host with no display
// (CLI-UX-1 D12): the browser flow cannot open there and would time out.
func UseDeviceFlow(goos, display, wayland string, requested bool) bool {
	if requested {
		return true
	}
	return goos == "linux" && display == "" && wayland == ""
}
