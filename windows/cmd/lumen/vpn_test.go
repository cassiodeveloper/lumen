package main

import "testing"

func TestIsVPN(t *testing.T) {
	for d, want := range map[string]bool{"PANGP Virtual Ethernet Adapter Secure": true, "TAP-Windows Adapter V9": true,
		"Cisco AnyConnect Secure Mobility Client Virtual Miniport Adapter": true, "Intel(R) Wi-Fi 6 AX201": false,
		"Realtek PCIe GbE Family Controller": false, "Hyper-V Virtual Ethernet Adapter": false} {
		if isVPN(6, d) != want {
			t.Errorf("%s want %v", d, want)
		}
	}
	if !isVPN(23, "WAN Miniport (IKEv2)") {
		t.Error("PPP is a VPN")
	}
}
