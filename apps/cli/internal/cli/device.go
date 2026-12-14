package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime"
	"sort"
	"strings"

	"github.com/tunnexio/tunnex/apps/cli/internal/api"
)

// DeviceCreateOptions are the inputs of `tunnex device create`.
type DeviceCreateOptions struct {
	Name       string
	FullTunnel bool
	Gateway    string // name or ID; required when several gateways are eligible
	Org        string // name, slug or ID; required when you belong to several
	Replace    bool   // revoke the device this machine holds after the new one is saved
}

// DeviceMeta is this machine's record of the device it holds. It carries no
// key material: the private key exists only in the 0600 WireGuard config.
type DeviceMeta struct {
	Server  string `json:"server"`
	OrgID   string `json:"org_id"`
	OrgName string `json:"org_name"`
	ID      string `json:"id"`
	Name    string `json:"name"`
	Gateway string `json:"gateway"`
}

// PlatformName is the platform reported for a device created here.
func PlatformName() string { return platformFor(runtime.GOOS) }

func platformFor(goos string) string {
	switch goos {
	case "linux", "windows":
		return goos
	case "darwin":
		return "macos"
	}
	return "other"
}

// CreateDevice creates a device and captures its ONE-TIME config (the config
// is served exactly once at creation and is never re-fetchable, so the CLI
// owns creation and writes atomically 0600 in the same breath).
//
// CLI-UX-1: the device is a STATIC profile (D1) so it carries the site's
// approved subnets and DNS, exactly like the console's Add device; the CLI has
// no route poller, so a managed profile could reach only the device pool. The
// gateway and organization are never guessed (D2), and an existing config is
// never silently orphaned (D7).
func CreateDevice(ctx context.Context, opts DeviceCreateOptions, out io.Writer) error {
	path, err := ConfigPath()
	if err != nil {
		return err
	}
	previous, hadPrevious, err := existingDevice()
	if err != nil {
		return err
	}
	if hadPrevious && !opts.Replace {
		return errors.New("this machine already holds a device config — run 'tunnex device create --name <name> --replace' to replace it (the old device is revoked), or 'tunnex device revoke' first")
	}
	if hadPrevious && (interfaceUp(interfaceName) || interfaceUp(legacyInterfaceName)) {
		// The running interface holds the old key; replacing under it would leave
		// a tunnel that looks up but carries a revoked device.
		return errors.New("the tunnel is up — run 'tunnex down' first, then replace the device and run 'tunnex up'")
	}

	cred, err := LoadActiveCredential()
	if err != nil {
		return err
	}
	client, err := NewAuthedClient(cred)
	if err != nil {
		return err
	}

	orgs, err := client.ListOrganizationsWithResponse(ctx)
	if err != nil {
		return err
	}
	if orgs.JSON200 == nil {
		return apiErr(orgs.StatusCode(), orgs.Body, "could not list organizations")
	}
	org, err := pickOrg(*orgs.JSON200, opts.Org)
	if err != nil {
		return err
	}

	nodes, err := client.ListNodesWithResponse(ctx, org.Id)
	if err != nil {
		return err
	}
	if nodes.JSON200 == nil {
		return apiErr(nodes.StatusCode(), nodes.Body, "could not list gateways")
	}
	node, err := pickGateway(*nodes.JSON200, opts.Gateway)
	if err != nil {
		return err
	}

	static := api.Static
	platform := PlatformName()
	fullTunnel := opts.FullTunnel
	resp, err := client.CreateDeviceWithResponse(ctx, org.Id, api.CreateDeviceJSONRequestBody{
		Name: opts.Name, NodeId: node.Id, FullTunnel: &fullTunnel,
		Provisioning: &static, Platform: &platform,
	})
	if err != nil {
		return err
	}
	if resp.JSON201 == nil {
		err := apiErr(resp.StatusCode(), resp.Body, "could not create the device")
		if hadPrevious && strings.Contains(err.Error(), "(device_limit)") {
			return fmt.Errorf("%w — you are at your device limit, so a replacement cannot be created alongside %q. Run 'tunnex device revoke', then 'tunnex device create'", err, previous.Name)
		}
		return err
	}
	if resp.JSON201.Config == nil || *resp.JSON201.Config == "" {
		return errors.New("the server returned no config (it is only served at creation)")
	}
	created := resp.JSON201.Device

	// Atomic + 0600: the private key is never on disk partially written or
	// world-readable, and it cannot be fetched again.
	if err := WriteFileAtomic0600(path, []byte(*resp.JSON201.Config)); err != nil {
		return fmt.Errorf("device created but the config could not be saved (it is NOT retrievable again — revoke device %q in the console and retry): %w",
			opts.Name, err)
	}
	if legacy, lerr := legacyConfigPath(); lerr == nil && hadPrevious {
		_ = os.Remove(legacy)
	}
	meta := DeviceMeta{Server: cred.Server, OrgID: org.Id.String(), OrgName: org.Name, ID: created.Id.String(), Name: opts.Name, Gateway: node.Name}
	if err := saveDeviceMeta(meta); err != nil {
		fmt.Fprintf(out, "warning: could not record the device for 'tunnex status': %v\n", err)
	}
	fmt.Fprintf(out, "Device %q created on %q. Config written to %s (0600).\n", opts.Name, node.Name, path)

	if hadPrevious {
		if previous.ID == "" {
			fmt.Fprintln(out, "The previous config was created by an older tunnex and names no device; revoke the old device in the console (Devices).")
		} else if rerr := revokeOnServer(ctx, client, previous); rerr != nil {
			fmt.Fprintf(out, "Could not revoke the previous device (%v). revoke %q in the console (Devices).\n", rerr, previous.Name)
		} else {
			fmt.Fprintf(out, "Revoked the previous device %q.\n", previous.Name)
		}
	}

	if resp.JSON201.PendingApproval != nil && *resp.JSON201.PendingApproval {
		fmt.Fprintln(out, "This device waits for an administrator to approve it (Devices → Approvals). It connects once approved: run 'tunnex up' then, and 'tunnex status' to check.")
		return nil
	}
	fmt.Fprintln(out, "Bring it up with: tunnex up")
	return nil
}

// pickOrg follows the console's rule: one is a default, several is a question.
func pickOrg(orgs []api.Organization, sel string) (api.Organization, error) {
	if len(orgs) == 0 {
		return api.Organization{}, errors.New("you are not a member of any organization yet")
	}
	if sel != "" {
		for _, o := range orgs {
			if o.Id.String() == sel || strings.EqualFold(o.Name, sel) || strings.EqualFold(o.Slug, sel) {
				return o, nil
			}
		}
		return api.Organization{}, fmt.Errorf("no organization %q — yours: %s", sel, orgNames(orgs))
	}
	if len(orgs) == 1 {
		return orgs[0], nil
	}
	return api.Organization{}, fmt.Errorf("you belong to several organizations — choose one with --org: %s", orgNames(orgs))
}

func orgNames(orgs []api.Organization) string {
	names := make([]string, 0, len(orgs))
	for _, o := range orgs {
		names = append(names, o.Name)
	}
	sort.Strings(names)
	return strings.Join(names, ", ")
}

// pickGateway mirrors apps/web/src/lib/nodepick.ts: eligible gateways are the
// active ones; one is a default, several is a question, none is an error.
// A one-time config spent on a wrong guess cannot be re-issued.
func pickGateway(nodes []api.Node, sel string) (api.Node, error) {
	var eligible []api.Node
	for _, n := range nodes {
		if n.Status == "active" {
			eligible = append(eligible, n)
		}
	}
	if len(eligible) == 0 {
		return api.Node{}, errors.New("no active gateway is enrolled — enroll a gateway first (Gateways → Enroll gateway)")
	}
	if sel != "" {
		for _, n := range eligible {
			if n.Id.String() == sel || n.Name == sel {
				return n, nil
			}
		}
		return api.Node{}, fmt.Errorf("no active gateway %q — active gateways: %s", sel, nodeNames(eligible))
	}
	if len(eligible) == 1 {
		return eligible[0], nil
	}
	return api.Node{}, fmt.Errorf("several gateways can take this device — choose one with --gateway: %s", nodeNames(eligible))
}

func nodeNames(nodes []api.Node) string {
	names := make([]string, 0, len(nodes))
	for _, n := range nodes {
		names = append(names, n.Name)
	}
	sort.Strings(names)
	return strings.Join(names, ", ")
}

// existingDevice reports whether this machine holds a config, and the device
// it names when one was recorded.
func existingDevice() (DeviceMeta, bool, error) {
	meta, err := loadDeviceMeta()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return DeviceMeta{}, false, err
	}
	for _, f := range []func() (string, error){ConfigPath, legacyConfigPath} {
		p, perr := f()
		if perr != nil {
			return DeviceMeta{}, false, perr
		}
		if _, serr := os.Stat(p); serr == nil {
			return meta, true, nil
		}
	}
	return meta, meta.ID != "", nil
}

func saveDeviceMeta(m DeviceMeta) error {
	p, err := deviceMetaPath()
	if err != nil {
		return err
	}
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return WriteFileAtomic0600(p, b)
}

func loadDeviceMeta() (DeviceMeta, error) {
	p, err := deviceMetaPath()
	if err != nil {
		return DeviceMeta{}, err
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return DeviceMeta{}, err
	}
	var m DeviceMeta
	if err := json.Unmarshal(b, &m); err != nil {
		return DeviceMeta{}, fmt.Errorf("corrupt device record %s: %w", p, err)
	}
	return m, nil
}

func revokeOnServer(ctx context.Context, client *api.ClientWithResponses, m DeviceMeta) error {
	orgID, err := parseUUID(m.OrgID)
	if err != nil {
		return err
	}
	devID, err := parseUUID(m.ID)
	if err != nil {
		return err
	}
	// The raw call: success is the status alone, so a 204 is accepted whatever
	// headers it carries; the body is read only to explain a refusal.
	resp, err := client.ClientInterface.RevokeDevice(ctx, orgID, devID)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNoContent {
		return nil
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	return apiErr(resp.StatusCode, body, "revoke refused")
}

// RevokeThisDevice brings the tunnel down, revokes the device this machine
// holds and forgets it locally (CLI-UX-1 D7). Local files stay when the server
// refuses, so nothing is lost on a failed attempt.
func RevokeThisDevice(ctx context.Context, out io.Writer) error {
	meta, err := loadDeviceMeta()
	if errors.Is(err, os.ErrNotExist) {
		return errors.New("this machine has no device record — if it holds a config from an older tunnex, revoke the device in the console (Devices)")
	}
	if err != nil {
		return err
	}
	cred, err := LoadActiveCredential()
	if err != nil {
		return err
	}
	client, err := NewAuthedClient(cred)
	if err != nil {
		return err
	}
	if interfaceUp(interfaceName) || interfaceUp(legacyInterfaceName) {
		if err := WgQuick("down", out); err != nil {
			return fmt.Errorf("could not bring the tunnel down: %w", err)
		}
	}
	if err := revokeOnServer(ctx, client, meta); err != nil {
		return fmt.Errorf("could not revoke %q: %w", meta.Name, err)
	}
	for _, f := range []func() (string, error){ConfigPath, legacyConfigPath, deviceMetaPath} {
		if p, perr := f(); perr == nil {
			if rerr := os.Remove(p); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
				return rerr
			}
		}
	}
	fmt.Fprintf(out, "Revoked %q and removed its config from this machine.\n", meta.Name)
	return nil
}
