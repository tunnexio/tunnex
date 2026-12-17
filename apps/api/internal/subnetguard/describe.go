package subnetguard

// Describe names what a refused candidate collided with, in words an operator reads (SMOKE-FIX-2 D5).
// The class values above are machine fields (audit metadata, the census) and never reach user text: before
// this, refusals read "overlaps the site_subnet range". For a site range the caller knows the owning
// network and passes its name; an empty name falls back to "another network". The range itself is always
// included, so the sentence stays true when a name cannot be resolved.
func Describe(ov Overlap, networkName string) string {
	r := ov.With.String()
	switch ov.Class {
	case ClassSiteSubnet:
		if networkName != "" {
			return r + ", the range of the network " + networkName
		}
		return r + ", the range of another network"
	case ClassPool:
		return r + ", the address range Tunnex gives to connected devices"
	case ClassVIPRange:
		return r + ", the service addresses of a Kubernetes cluster"
	case ClassReserved:
		return r + ", a reserved range"
	case ClassIPsecRemote:
		return r + ", a remote range of a cloud VPN connection"
	case ClassIPsecInside:
		return r + ", the tunnel addresses of a cloud VPN connection"
	case ClassIPsecUnderlay:
		return r + ", the outer addresses of a cloud VPN connection"
	default:
		// Check fails closed on an uncollected set with a zero Overlap: there is no range to name.
		return "an address range this organization already uses"
	}
}
