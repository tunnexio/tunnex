package subnetguard

import (
	"net/netip"
	"strings"
	"testing"
)

// TestDescribeNeverLeaksClassNames (SMOKE-FIX-2 D5): every class renders as words with its range, and no
// internal class name (site_subnet, vip_range, ipsec_*) or "roadmap" reaches the sentence.
func TestDescribeNeverLeaksClassNames(t *testing.T) {
	r := netip.MustParsePrefix("10.30.0.0/24")
	cases := []struct {
		ov   Overlap
		name string
		want string
	}{
		{Overlap{With: r, Class: ClassSiteSubnet}, "Network B", "10.30.0.0/24, the range of the network Network B"},
		{Overlap{With: r, Class: ClassSiteSubnet}, "", "10.30.0.0/24, the range of another network"},
		{Overlap{With: r, Class: ClassPool}, "", "10.30.0.0/24, the address range Tunnex gives to connected devices"},
		{Overlap{With: r, Class: ClassVIPRange}, "", "10.30.0.0/24, the service addresses of a Kubernetes cluster"},
		{Overlap{With: r, Class: ClassReserved}, "", "10.30.0.0/24, a reserved range"},
		{Overlap{With: r, Class: ClassIPsecRemote}, "", "10.30.0.0/24, a remote range of a cloud VPN connection"},
		{Overlap{With: r, Class: ClassIPsecInside}, "", "10.30.0.0/24, the tunnel addresses of a cloud VPN connection"},
		{Overlap{With: r, Class: ClassIPsecUnderlay}, "", "10.30.0.0/24, the outer addresses of a cloud VPN connection"},
		{Overlap{}, "", "an address range this organization already uses"},
	}
	for _, c := range cases {
		got := Describe(c.ov, c.name)
		if got != c.want {
			t.Errorf("Describe(%s, %q) = %q, want %q", c.ov.Class, c.name, got, c.want)
		}
		for _, leak := range []string{"site_subnet", "vip_range", "ipsec_", "roadmap", "pool "} {
			if strings.Contains(got, leak) {
				t.Errorf("Describe(%s) leaks %q: %q", c.ov.Class, leak, got)
			}
		}
	}
}
