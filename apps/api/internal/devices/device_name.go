package devices

import (
	"regexp"
	"strings"
)

var (
	generatedIPv4Label = regexp.MustCompile(`^(ip-)?\d{1,3}([-.]\d{1,3}){3}$`)
	generatedMACLabel  = regexp.MustCompile(`^([0-9a-f]{2}[-:]?){5}[0-9a-f]{2}$`)
	generatedWinLabel  = regexp.MustCompile(`^(desktop|laptop|win)-[0-9a-z]{6,8}$`)
	generatedHexLabel  = regexp.MustCompile(`^[0-9a-f]{12,}$`)
)

// ReadableClientDeviceName turns the hostname-derived name a desktop client sends into one a person can
// read (SMOKE-FIX-1 F8). Deterministic: the same input always gives the same name. A name that already
// reads well is kept, minus the client prefix and any DNS suffix; a machine-generated one becomes
// "<OS> device".
func ReadableClientDeviceName(name, platform string) string {
	raw := strings.TrimSpace(name)
	// Only the desktop client's own generated form is touched; a name typed into the CLI (--name) or the
	// console arrives without this prefix and is kept exactly.
	const prefix = "tunnex-desktop-"
	if !strings.HasPrefix(strings.ToLower(raw), prefix) {
		return name
	}
	label := raw[len(prefix):]
	// A dotted IPv4 stays whole so it is recognised as one; any other DNS name keeps its first label.
	if !generatedIPv4Label.MatchString(label) {
		if dot := strings.IndexByte(label, '.'); dot > 0 {
			label = label[:dot]
		}
	}
	lower := strings.ToLower(label)
	if label == "" || lower == "localhost" || generatedIPv4Label.MatchString(lower) || generatedMACLabel.MatchString(lower) ||
		generatedWinLabel.MatchString(lower) || generatedHexLabel.MatchString(lower) {
		return platformDeviceName(platform)
	}
	return label
}

func platformDeviceName(platform string) string {
	switch strings.ToLower(strings.TrimSpace(platform)) {
	case "macos", "darwin", "mac", "osx":
		return "Mac device"
	case "windows", "win32", "win":
		return "Windows device"
	case "linux":
		return "Linux device"
	case "ios":
		return "iPhone or iPad"
	case "android":
		return "Android device"
	default:
		return "Device"
	}
}
