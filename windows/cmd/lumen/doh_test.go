package main

import (
	"net/netip"
	"strings"
	"testing"

	"lumen.local/agent/core"
)

func covers(t *testing.T, list []string, ip string) bool {
	a := netip.MustParseAddr(ip)
	for _, e := range list {
		if lo, hi, ok := strings.Cut(e, "-"); ok {
			l, h := netip.MustParseAddr(lo), netip.MustParseAddr(hi)
			if h.Less(l) {
				t.Fatalf("backwards range %s", e)
			}
			if !a.Less(l) && !h.Less(a) {
				return true
			}
		} else if strings.Contains(e, "/") {
			p := netip.MustParsePrefix(e)
			if p != p.Masked() {
				t.Fatalf("%s is not a network", e)
			}
			if p.Contains(a) {
				return true
			}
		} else if netip.MustParseAddr(e) == a {
			return true
		}
	}
	return false
}

func TestDoHAddresses(t *testing.T) {
	for _, d := range core.FamilyDoH {
		for _, ip := range d.IPs {
			if covers(t, dohV4, ip) || covers(t, dohV6, ip) {
				t.Errorf("%s is our own way out", ip)
			}
		}
	}
	for _, ip := range []string{"8.8.8.8", "1.1.1.1", "1.1.1.2", "9.9.9.10", "94.140.14.140", "45.90.28.77", "76.76.2.0", "194.242.2.2", "185.228.168.9"} {
		if !covers(t, dohV4, ip) {
			t.Errorf("%s open", ip)
		}
	}
	for _, ip := range []string{"2001:4860:4860::8888", "2606:4700:4700::1111", "2620:fe::fe", "2620:119:35::35", "2a10:50c0::ad1:ff", "2a07:a8c0::12:3456", "2a07:e340::2"} {
		if !covers(t, dohV6, ip) {
			t.Errorf("%s open", ip)
		}
	}
	// Ordinary sites on the same networks.
	for _, ip := range []string{"142.250.79.78", "104.16.132.229", "146.112.62.105"} {
		if covers(t, dohV4, ip) {
			t.Errorf("%s blocked by mistake", ip)
		}
	}
	if covers(t, dohV6, "2606:4700::6810:84e5") || covers(t, dohV6, "2a00:1450:4001:80b::200e") {
		t.Error("ordinary IPv6 site blocked by mistake")
	}
}
