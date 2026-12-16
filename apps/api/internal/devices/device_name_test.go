package devices

import "testing"

func TestReadableClientDeviceName(t *testing.T) {
	for _, tc := range []struct{ name, platform, want string }{
		{"tunnex-desktop-ip-192-168-1-33.us-west-2.compute.internal", "macos", "Mac device"},
		{"tunnex-desktop-192.168.1.33", "windows", "Windows device"},
		{"tunnex-desktop-DESKTOP-7H3K2LQ", "windows", "Windows device"},
		{"tunnex-desktop-localhost", "linux", "Linux device"},
		{"tunnex-desktop-a4-83-e7-12-34-56", "", "Device"},
		{"tunnex-desktop-Ashas-MacBook-Pro.local", "macos", "Ashas-MacBook-Pro"},
		{"tunnex-desktop-finance-laptop", "linux", "finance-laptop"},
		{"Asha's laptop", "macos", "Asha's laptop"},
		{"build.prod", "linux", "build.prod"},
		{"ip-10-0-0-1", "linux", "ip-10-0-0-1"},
	} {
		if got := ReadableClientDeviceName(tc.name, tc.platform); got != tc.want {
			t.Errorf("%q (%s) = %q, want %q", tc.name, tc.platform, got, tc.want)
		}
		if again := ReadableClientDeviceName(tc.name, tc.platform); again != ReadableClientDeviceName(tc.name, tc.platform) {
			t.Errorf("not deterministic")
		}
	}
}

func TestReadableNameOnlyOnTheManagedDesktopPath(t *testing.T) {
	typed := CreateInput{Name: "ip-10-0-0-1", Kind: "human"}
	if managedHumanKeyReplayEligible(typed) {
		t.Fatal("a console-created device without a client key would be renamed")
	}
}
