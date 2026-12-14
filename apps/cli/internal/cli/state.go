// Package cli implements the tunnex CLI: login (loopback + device-code
// fallback), logout, device creation (the one-time config capture), and the
// wg-quick up/down wrapper.
package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"time"
)

// Host hooks, replaced in tests.
var (
	geteuid        = os.Geteuid
	lookupUserHome = func(name string) (string, error) {
		u, err := user.Lookup(name)
		if err != nil {
			return "", err
		}
		return u.HomeDir, nil
	}
	chown  = os.Lchown
	fchown = func(f *os.File, uid, gid int) error { return f.Chown(uid, gid) }
)

// Credential is the locally-stored CLI credential (0600). The token is the
// only secret; everything else is display metadata.
type Credential struct {
	Server      string    `json:"server"`
	Token       string    `json:"token"`
	Fingerprint string    `json:"fingerprint"`
	ExpiresAt   time.Time `json:"expires_at"`
}

// ManagedAgentState is the local handoff from one-time F03 bootstrap to the
// steady-state F04 runtime. The credential is a secret and the file is always
// written 0600; the applied revision is only a restart optimization.

// StateDir resolves the CLI state directory (~/.config/tunnex, XDG-aware).
//
// CLI-UX-1 D3: under sudo, HOME is root's, so `sudo tunnex up` used to look in
// /root and tell the user to create a device again (spending a one-time config).
// When running as root for a sudo user, and no directory was set explicitly,
// the state directory is that user's.
func StateDir() (string, error) {
	if v := os.Getenv("TUNNEX_STATE_DIR"); v != "" {
		return v, nil
	}
	base := os.Getenv("XDG_CONFIG_HOME")
	if base == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		if h, ok := sudoUserHome(); ok {
			home = h
		}
		base = filepath.Join(home, ".config")
	}
	return filepath.Join(base, "tunnex"), nil
}

// sudoUserHome is the invoking user's home when this process is root through
// sudo and no state location was given explicitly.
func sudoUserHome() (string, bool) {
	if geteuid() != 0 || os.Getenv("TUNNEX_STATE_DIR") != "" || os.Getenv("XDG_CONFIG_HOME") != "" {
		return "", false
	}
	name := os.Getenv("SUDO_USER")
	if name == "" || name == "root" {
		return "", false
	}
	home, err := lookupUserHome(name)
	if err != nil || home == "" {
		return "", false
	}
	return home, true
}

// sudoOwner is the uid/gid files must be given back to when they are written
// into a sudo user's state directory.
func sudoOwner() (int, int, bool) {
	if _, ok := sudoUserHome(); !ok {
		return 0, 0, false
	}
	uid, err1 := strconv.Atoi(os.Getenv("SUDO_UID"))
	gid, err2 := strconv.Atoi(os.Getenv("SUDO_GID"))
	if err1 != nil || err2 != nil {
		return 0, 0, false
	}
	return uid, gid, true
}

// giveBackDir hands a directory created under sudo back to the invoking user,
// so the next run without sudo can use it. Lchown: never follows a symlink.
func giveBackDir(path string) error {
	uid, gid, ok := sudoOwner()
	if !ok {
		return nil
	}
	return chown(path, uid, gid)
}

func credentialPath() (string, error) {
	dir, err := StateDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "credential.json"), nil
}

// ConfigPath is where the WireGuard device config lives (0600). CLI-UX-1 D4:
// wg-quick names the interface after the file, so the file is tunnex.conf.
func ConfigPath() (string, error) {
	return statePath("tunnex.conf")
}

// legacyConfigPath is the file older CLIs wrote (interface "device").
func legacyConfigPath() (string, error) {
	return statePath("device.conf")
}

// deviceMetaPath holds the created device's identity (no key material).
func deviceMetaPath() (string, error) {
	return statePath("device.json")
}

func statePath(name string) (string, error) {
	dir, err := StateDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, name), nil
}

// WriteFileAtomic0600 writes data to path with 0600 permissions via a same-dir
// temp file + rename: the file is never observable partially written or with
// looser permissions (the browser's ~/Downloads drop is the anti-pattern).
func WriteFileAtomic0600(path string, data []byte) error {
	dir := filepath.Dir(path)
	var created []string
	for d := dir; ; d = filepath.Dir(d) {
		if _, err := os.Stat(d); err == nil || filepath.Dir(d) == d || len(created) == 2 {
			break
		}
		created = append(created, d)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	for _, d := range created {
		if err := giveBackDir(d); err != nil {
			return err
		}
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) //nolint:errcheck // no-op after successful rename
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	// Ownership is set on the open file before the rename, never by path
	// afterwards: a path-based chown as root would follow a symlink swapped in.
	if uid, gid, ok := sudoOwner(); ok {
		if err := fchown(tmp, uid, gid); err != nil {
			tmp.Close()
			return err
		}
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

// SaveCredential persists the credential (atomic, 0600).
func SaveCredential(c Credential) error {
	p, err := credentialPath()
	if err != nil {
		return err
	}
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return WriteFileAtomic0600(p, b)
}

// LoadCredential reads the stored credential; ErrNotLoggedIn if absent.
var ErrNotLoggedIn = errors.New("not logged in — run 'tunnex login'")

func LoadCredential() (Credential, error) {
	p, err := credentialPath()
	if err != nil {
		return Credential{}, err
	}
	b, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return Credential{}, ErrNotLoggedIn
	}
	if err != nil {
		return Credential{}, err
	}
	var c Credential
	if err := json.Unmarshal(b, &c); err != nil {
		return Credential{}, fmt.Errorf("corrupt credential file %s: %w", p, err)
	}
	return c, nil
}

// DeleteCredential removes the local credential (idempotent).
func DeleteCredential() error {
	p, err := credentialPath()
	if err != nil {
		return err
	}
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
