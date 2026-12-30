// SPDX-License-Identifier: GPL-3.0-or-later
package core

import "strings"

type Verdict int

const (
	Forward Verdict = iota
	BlockAdult
	BlockBypass
	SafeSearch
	LocalHub
	WorkVPN
)

var bypassExact = map[string]bool{
	"use-application-dns.net": true, "mask.icloud.com": true, "mask-h2.icloud.com": true,
	"mask-api.icloud.com": true, "doh.opendns.com": true, "dns.google": true,
	"dns.google.com": true, "dns64.dns.google": true, "dns.quad9.net": true,
	"dns.adguard.com": true, "dns.adguard-dns.com": true, "doh.cleanbrowsing.org": true,
	"dns.nextdns.io": true,
}

func isBypass(n string) bool {
	return bypassExact[n] || n == "cloudflare-dns.com" ||
		strings.HasSuffix(n, ".cloudflare-dns.com") || strings.HasSuffix(n, ".dns.nextdns.io")
}

func isGoogleSearch(n string) bool {
	rest, ok := strings.CutPrefix(strings.TrimPrefix(n, "www."), "google.")
	if !ok {
		return false
	}
	parts := strings.Split(rest, ".")
	if len(parts) > 2 || len(parts[len(parts)-1]) < 2 {
		return false
	}
	for _, p := range parts {
		if p == "" || len(p) > 3 || strings.Trim(p, "abcdefghijklmnopqrstuvwxyz") != "" {
			return false
		}
	}
	return true
}

func SafeSearchTarget(n string) string {
	if isGoogleSearch(n) {
		return "forcesafesearch.google.com"
	}
	switch n {
	case "youtube.com", "www.youtube.com", "m.youtube.com", "youtubei.googleapis.com",
		"youtube.googleapis.com", "www.youtube-nocookie.com":
		return "restrict.youtube.com"
	case "bing.com", "www.bing.com":
		return "strict.bing.com"
	case "duckduckgo.com", "www.duckduckgo.com", "start.duckduckgo.com", "html.duckduckgo.com":
		return "safe.duckduckgo.com"
	}
	return ""
}

// workVPN are remote-work services that the public bypass list also carries.
// Opening them is safe: names keep being filtered here with the VPN on.
// Consumer VPNs and web proxies stay blocked.
var workVPN = []string{"tailscale.com", "zerotier.com", "twingate.com", "netbird.io",
	"gpcloudservice.com", "mus.cisco.com", "vpn.azure.com"}

func under(n, parent string) bool { return n == parent || strings.HasSuffix(n, "."+parent) }

func isWorkVPN(n string) bool {
	for _, d := range workVPN {
		if under(n, d) {
			return true
		}
	}
	return false
}

// Decide has no allow list on purpose: nothing on this machine can open an
// adult or bypass domain.
func Decide(adult, bypass Set, n string) Verdict {
	switch {
	case n == "lumen.local" || n == "lumen.lan" || n == "lumen":
		return LocalHub
	case adult.Match(n):
		return BlockAdult
	case isWorkVPN(n):
		return WorkVPN
	case isBypass(n) || bypass.Match(n):
		return BlockBypass
	case SafeSearchTarget(n) != "":
		return SafeSearch
	}
	return Forward
}
