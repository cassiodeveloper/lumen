// SPDX-License-Identifier: GPL-3.0-or-later
package main

import "strings"

// isVPN recognises a VPN adapter by its type or, for the many clients that
// pose as a plain network card, by the driver's name.
func isVPN(ifType uint32, desc string) bool {
	switch ifType {
	case 23, 53, 131: // PPP, virtual, tunnel
		return true
	}
	desc = strings.ToLower(desc)
	for _, s := range []string{"vpn", "tap-windows", "wintun", "wireguard", "anyconnect", "cisco secure client",
		"pangp", "globalprotect", "fortinet", "juniper", "pulse secure", "ivanti", "check point", "sonicwall",
		"zscaler", "netskope", "tailscale", "zerotier", "twingate", "sophos", "watchguard", "f5 networks"} {
		if strings.Contains(desc, s) {
			return true
		}
	}
	return false
}
