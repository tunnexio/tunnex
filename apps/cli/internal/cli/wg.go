package cli

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// Host hooks, replaced in tests.
var (
	runWgQuick = func(action, path string) error {
		cmd := exec.Command("wg-quick", action, path)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
		return cmd.Run()
	}
	lookPath  = exec.LookPath
	netDir    = "/sys/class/net"
	osRelease = func() string {
		b, _ := os.ReadFile("/etc/os-release")
		return string(b)
	}
)

const (
	interfaceName       = "tunnex"
	legacyInterfaceName = "device"
)

// interfaceUp reports whether a network interface of that name exists.
func interfaceUp(name string) bool {
	_, err := os.Stat(filepath.Join(netDir, name))
	return err == nil
}

// WgQuick brings the tunnel up or down with wg-quick. wg-quick asks for sudo
// by itself when it is not root; its own errors are shown as they are.
func WgQuick(action string, out io.Writer) error {
	switch action {
	case "up":
		// CLI-ROUTES-1: up refreshes the config from the control plane first.
		return Up(context.Background(), out)
	case "down":
	default:
		return fmt.Errorf("unsupported action %q", action)
	}
	path, err := activeConfig(action, out)
	if err != nil {
		return err
	}
	if _, err := lookPath("wg-quick"); err != nil {
		return fmt.Errorf("wg-quick not found — %s", wireguardInstallHint())
	}
	return runWgQuick(action, path)
}

// activeConfig picks the config file for this action. CLI-UX-1 D4: an older
// device.conf (interface "device") becomes tunnex.conf on the next up, but
// only when the old interface is not running; down keeps working on it.
func activeConfig(action string, out io.Writer) (string, error) {
	path, err := ConfigPath()
	if err != nil {
		return "", err
	}
	if _, err := os.Stat(path); err == nil {
		return path, nil
	}
	legacy, err := legacyConfigPath()
	if err != nil {
		return "", err
	}
	if _, err := os.Stat(legacy); err != nil {
		return "", errors.New("no device config found — run 'tunnex device create --name <name>' first")
	}
	if action == "down" || interfaceUp(legacyInterfaceName) {
		if action == "up" {
			return "", errors.New("the tunnel is running under its old interface name — run 'tunnex down' first, then 'tunnex up'")
		}
		return legacy, nil
	}
	if err := os.Rename(legacy, path); err != nil {
		return "", fmt.Errorf("could not rename %s to %s: %w", legacy, path, err)
	}
	fmt.Fprintf(out, "Renamed %s to %s; the interface is now %q.\n", filepath.Base(legacy), filepath.Base(path), interfaceName)
	return path, nil
}

// checkResolverConfig stops before wg-quick when the config sets DNS and nothing on
// this host can apply it (CLI-UX-1 D8). Without it wg-quick brings the
// interface up and then deletes it again.
func checkResolverConfig(config []byte) error {
	hasDNS := false
	sc := bufio.NewScanner(bytes.NewReader(config))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if k, _, ok := strings.Cut(line, "="); ok && strings.EqualFold(strings.TrimSpace(k), "DNS") {
			hasDNS = true
			break
		}
	}
	if !hasDNS {
		return nil
	}
	if _, err := lookPath("resolvconf"); err == nil {
		return nil
	}
	return errors.New("this device's config sets DNS, and this host has no resolvconf to apply it — install systemd-resolved or openresolv, then run 'tunnex up' again")
}

// wireguardInstallHint names the install command for this host's package
// manager (CLI-UX-1 D9).
func wireguardInstallHint() string {
	id, like := "", ""
	for _, line := range strings.Split(osRelease(), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		v = strings.Trim(v, `"'`)
		switch k {
		case "ID":
			id = v
		case "ID_LIKE":
			like = v
		}
	}
	family := " " + id + " " + like + " "
	switch {
	case strings.Contains(family, " debian ") || strings.Contains(family, " ubuntu "):
		return "install it: sudo apt install wireguard-tools"
	case strings.Contains(family, " fedora ") || strings.Contains(family, " rhel ") || strings.Contains(family, " centos "):
		return "install it: sudo dnf install wireguard-tools"
	case strings.Contains(family, " arch "):
		return "install it: sudo pacman -S wireguard-tools"
	case strings.Contains(family, " alpine "):
		return "install it: sudo apk add wireguard-tools"
	case strings.Contains(family, " suse ") || strings.Contains(family, " opensuse "):
		return "install it: sudo zypper install wireguard-tools"
	}
	return "install wireguard-tools with your package manager"
}
