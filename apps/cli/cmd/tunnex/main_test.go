package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/tunnexio/tunnex/apps/cli/internal/cli"
)

func TestOrdinaryHelpOmitsShelvedSandbox(t *testing.T) {
	var out bytes.Buffer
	writeUsage(&out)
	help := out.String()
	if strings.Contains(help, "sandbox") {
		t.Fatalf("ordinary help exposes shelved sandbox: %s", help)
	}
	for _, command := range []string{"editor", "login", "logout", "device create", "up | down", "k8s", "ai models", "workload run", "beam publish|resume|policy|audience|list|get|pause|stop|extend", "version"} {
		if !strings.Contains(help, "tunnex "+command) {
			t.Errorf("ordinary help lost %q", command)
		}
	}
}

func TestBuildVersionLineIsOnlyBuildVersion(t *testing.T) {
	previous := version
	t.Cleanup(func() { version = previous })

	version = "v0.9.1"
	var out bytes.Buffer
	if err := writeVersion(&out); err != nil {
		t.Fatalf("writeVersion: %v", err)
	}
	if got := out.String(); got != "v0.9.1\n" {
		t.Fatalf("version output = %q, want only exact injected version and newline", got)
	}

	version = "  "
	if got := buildVersionLine(); got != "unknown" {
		t.Fatalf("empty build version = %q, want truthful unknown", got)
	}
}

// CLI-UX-1 D6, D7, D11: help lists the new commands, usage errors exit 2, and
// --help on up/down/status prints usage without touching the tunnel.
func TestHelpListsDeviceLifecycle(t *testing.T) {
	var out bytes.Buffer
	writeUsage(&out)
	for _, command := range []string{"tunnex status", "tunnex device revoke", "--gateway", "--org", "--replace"} {
		if !strings.Contains(out.String(), command) {
			t.Errorf("help lost %q", command)
		}
	}
}

func TestUsageErrorsExitTwo(t *testing.T) {
	t.Setenv("TUNNEX_STATE_DIR", t.TempDir())
	for _, args := range [][]string{
		{},
		{"nope"},
		{"device"},
		{"device", "rename"},
		{"device", "create"},
		{"device", "create", "--name"},
		{"login", "--server", "http://cp.example.com"},
	} {
		var stdout, stderr bytes.Buffer
		if code := run(t.Context(), args, &stdout, &stderr); code != 2 {
			t.Errorf("%v: exit %d, want 2 (stderr %q)", args, code, stderr.String())
		}
	}
}

func TestHelpFlagsDoNothing(t *testing.T) {
	t.Setenv("TUNNEX_STATE_DIR", t.TempDir())
	for _, args := range [][]string{{"up", "--help"}, {"down", "-h"}, {"status", "--help"}, {"device", "revoke", "--help"}, {"device", "create", "--help"}} {
		var stdout, stderr bytes.Buffer
		if code := run(t.Context(), args, &stdout, &stderr); code != 0 {
			t.Errorf("%v: exit %d (stderr %q)", args, code, stderr.String())
		}
		if !strings.Contains(stdout.String()+stderr.String(), "Usage") {
			t.Errorf("%v: no usage printed", args)
		}
	}
}

// WL-UX-1 D5: run returns the application's exit code and prints nothing extra.
func TestWorkloadExitCodePassesThrough(t *testing.T) {
	var stderr bytes.Buffer
	if code := exitFor(cli.WorkloadExitError{Code: 7}, &stderr); code != 7 || stderr.Len() != 0 {
		t.Fatalf("code %d, stderr %q", code, stderr.String())
	}
}
