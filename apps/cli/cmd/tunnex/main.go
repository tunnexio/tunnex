// Command tunnex is the Tunnex CLI: login/logout, device creation (one-time
// config capture), and the wg-quick up/down wrapper (S5.1).
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"

	"github.com/tunnexio/tunnex/apps/cli/internal/cli"
)

// version is set from the release tag with -X main.version=<tag>. A source
// build remains "dev" and the Kubernetes lifecycle then requires an explicit
// chart version or local chart path instead of guessing a published artifact.
var version = "dev"

func usage() {
	writeUsage(os.Stderr)
}

func writeUsage(out io.Writer) {
	fmt.Fprint(out, `tunnex — self-hosted VPN & Zero Trust

Usage:
  tunnex editor --server HTTPS_URL --org UUID --target UUID --account USER [--ca PEM]
                                            approve and open VS Code Remote SSH
  tunnex login  [--server URL] [--device]   sign in (browser; device code on hosts without a display)
  tunnex logout                             revoke the credential and forget it locally
  tunnex device create --name NAME [--gateway NAME|ID] [--org NAME|ID] [--full-tunnel] [--replace]
                                            create a device and capture its one-time config
  tunnex device revoke                      revoke this machine's device and remove its config
  tunnex up | down                          bring the WireGuard tunnel up/down (wg-quick asks for sudo);
                                            up fetches this device's current routes first and applies
                                            new routes when the tunnel is already up
  tunnex status                             sign-in, device and tunnel state (exit 0 when connected)
  tunnex k8s <verb> [flags]                 Kubernetes gateway install and lifecycle
  tunnex ai models --org UUID              list models granted to your user groups
  tunnex ai chat --org UUID --model ID --prompt TEXT
                                            call a model using your Tunnex login
  tunnex workload run --config FILE -- COMMAND [ARGS...]
                                            connect an application with renewable workload authentication
  tunnex workload enroll|token|rotate|retire --config FILE
                                            enroll, obtain a token, rotate the key, or permanently retire
  tunnex beam publish|resume|policy|audience|list|get|pause|stop|extend
                                            share a local app using this CLI login (foreground)
  tunnex version                            print the exact CLI build version
`)
}

func buildVersionLine() string {
	v := strings.TrimSpace(version)
	if v == "" {
		return "unknown"
	}
	return v
}

func writeVersion(out io.Writer) error {
	_, err := fmt.Fprintln(out, buildVersionLine())
	return err
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

// errUsage marks a usage error: the command line itself was wrong (exit 2).
var errUsage = errors.New("usage")

func isHelp(args []string) bool {
	for _, a := range args {
		if a == "-h" || a == "--help" || a == "help" {
			return true
		}
	}
	return false
}

// run executes one command and returns the process exit code: 0 success,
// 1 failure, 2 a usage error (CLI-UX-1 D11).
func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) < 1 {
		writeUsage(stderr)
		return 2
	}
	var err error
	switch args[0] {
	case "editor":
		fs := flag.NewFlagSet("editor", flag.ExitOnError)
		server := fs.String("server", os.Getenv("TUNNEX_SERVER"), "HTTPS control plane")
		org := fs.String("org", "", "organization UUID")
		target := fs.String("target", "", "registered server UUID")
		account := fs.String("account", "", "granted Linux account")
		ca := fs.String("ca", "", "additional trusted control-plane CA PEM")
		_ = fs.Parse(args[1:])
		err = cli.Editor(ctx, cli.EditorOptions{Server: *server, Org: *org, Target: *target, Account: *account, CA: *ca})
	case "editor-proxy":
		fs := flag.NewFlagSet("editor-proxy", flag.ExitOnError)
		connection := fs.String("connection", "", "private editor connection file")
		_ = fs.Parse(args[1:])
		err = cli.EditorProxy(ctx, *connection)
	case "login":
		fs := flag.NewFlagSet("login", flag.ContinueOnError)
		fs.SetOutput(stderr)
		server := fs.String("server", os.Getenv("TUNNEX_SERVER"), "Tunnex server base URL (or TUNNEX_SERVER)")
		device := fs.Bool("device", false, "use the device-code flow (no local browser)")
		if perr := fs.Parse(args[1:]); perr != nil {
			return parseExit(perr)
		}
		if *server == "" {
			err = fmt.Errorf("%w: no server: pass --server https://your-tunnex or set TUNNEX_SERVER", errUsage)
			break
		}
		s, verr := cli.ValidateServerURL(*server)
		if verr != nil {
			err = fmt.Errorf("%w: %v", errUsage, verr)
			break
		}
		if cli.UseDeviceFlow(runtime.GOOS, os.Getenv("DISPLAY"), os.Getenv("WAYLAND_DISPLAY"), *device) {
			if !*device {
				fmt.Fprintln(stdout, "No display found, so signing in with a device code.")
			}
			err = cli.LoginDevice(ctx, s)
		} else {
			err = cli.Login(ctx, s)
		}
	case "beam":
		err = cli.Beam(ctx, args[1:], stdout, buildVersionLine())
	case "sandbox":
		// TODO(sandbox-reentry): restore help and lifecycle together; see
		// docs/S-sandbox-shelved-main-reentry.md.
		err = cli.SandboxLifecycle(ctx, args[1:], stdout)
	case "ai":
		err = cli.AI(ctx, args[1:], stdout)
	case "workload":
		err = cli.Workload(ctx, args[1:], stdout)
	case "logout":
		err = cli.Logout(ctx)
	case "device":
		err = runDevice(ctx, args[1:], stdout, stderr)
	case "up", "down":
		if isHelp(args[1:]) {
			writeUsage(stdout)
			return 0
		}
		if len(args) > 1 {
			err = fmt.Errorf("%w: '%s' takes no arguments", errUsage, args[0])
			break
		}
		if args[0] == "up" {
			// CLI-ROUTES-1: refresh the routes from the control plane, then bring up or apply.
			err = cli.Up(ctx, stdout)
			break
		}
		err = cli.WgQuick(args[0], stdout)
	case "status":
		if isHelp(args[1:]) {
			writeUsage(stdout)
			return 0
		}
		if len(args) > 1 {
			err = fmt.Errorf("%w: 'status' takes no arguments", errUsage)
			break
		}
		return cli.Status(ctx, stdout)
	case "k8s":
		err = cli.RunK8s(ctx, args[1:], version)
	case "version":
		err = writeVersion(stdout)
	case "-h", "--help", "help":
		writeUsage(stdout)
		return 0
	default:
		writeUsage(stderr)
		return 2
	}
	return exitFor(err, stderr)
}

// exitFor turns a command's error into its exit code and message.
func exitFor(err error, stderr io.Writer) int {
	if err != nil {
		// An expired credential prints ONLY the actionable line (S5.1 acceptance),
		// never a raw "error: …" dump.
		if errors.Is(err, cli.ErrCredentialExpired) {
			fmt.Fprintln(stderr, cli.ExpiredCredentialLine)
			return 1
		}
		// WL-UX-1 D5: the application already reported its own failure; exit
		// the way it did, without adding a line of ours.
		var appExit cli.WorkloadExitError
		if errors.As(err, &appExit) {
			return appExit.Code
		}
		if errors.Is(err, errUsage) {
			fmt.Fprintln(stderr, "error:", strings.TrimPrefix(err.Error(), errUsage.Error()+": "))
			return 2
		}
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	return 0
}

func parseExit(err error) int {
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	return 2
}

func runDevice(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) < 1 {
		writeUsage(stderr)
		return fmt.Errorf("%w: choose 'device create' or 'device revoke'", errUsage)
	}
	switch args[0] {
	case "create":
		fs := flag.NewFlagSet("device create", flag.ContinueOnError)
		fs.SetOutput(stderr)
		name := fs.String("name", "", "device name (required)")
		gateway := fs.String("gateway", "", "gateway name or ID (required when several are active)")
		org := fs.String("org", "", "organization name or ID (required when you belong to several)")
		full := fs.Bool("full-tunnel", false, "route all traffic through the tunnel")
		replace := fs.Bool("replace", false, "replace this machine's device; the old one is revoked")
		if err := fs.Parse(args[1:]); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				writeUsage(stdout)
				return nil
			}
			return fmt.Errorf("%w: %v", errUsage, err)
		}
		if *name == "" {
			return fmt.Errorf("%w: --name is required", errUsage)
		}
		if fs.NArg() > 0 {
			return fmt.Errorf("%w: unexpected argument %q", errUsage, fs.Arg(0))
		}
		return cli.CreateDevice(ctx, cli.DeviceCreateOptions{Name: *name, FullTunnel: *full, Gateway: *gateway, Org: *org, Replace: *replace}, stdout)
	case "revoke":
		if isHelp(args[1:]) {
			writeUsage(stdout)
			return nil
		}
		if len(args) > 1 {
			return fmt.Errorf("%w: 'device revoke' takes no arguments", errUsage)
		}
		return cli.RevokeThisDevice(ctx, stdout)
	}
	writeUsage(stderr)
	return fmt.Errorf("%w: unknown device command %q", errUsage, args[0])
}
