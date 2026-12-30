// SPDX-License-Identifier: GPL-3.0-or-later
package main

// Public resolvers that answer encrypted DNS on a bare IP, which no DNS filter
// can see. Only addresses that serve nothing but DNS: blocking a shared one
// would take innocent sites down. The family filters the app itself uses away
// from home (core.FamilyDoH) must never be here.
// Checked against HaGeZi's ips/doh.txt and the DNSCrypt public-resolvers list.
const dohPorts = "443,5443,8443"

var dohV4 = []string{
	"8.8.8.8", "8.8.4.4", // Google
	"1.1.1.1", "1.0.0.1", "1.1.1.2", "1.0.0.2", "104.16.248.249", "104.16.249.249", // Cloudflare
	"9.9.9.9-9.9.9.13", "149.112.112.9-149.112.112.13", "149.112.112.112", // Quad9
	"208.67.222.222", "208.67.220.220", "208.67.222.123", "208.67.220.123",
	"208.67.222.2", "208.67.220.2", "146.112.41.2-146.112.41.5", // OpenDNS
	"94.140.14.0/24", "94.140.15.0/24", // AdGuard
	"45.90.28.0/24", "45.90.30.0/24", // NextDNS
	"76.76.2.0/24", "76.76.10.0/24", // Control D
	"194.242.2.0/24",                                                     // Mullvad
	"185.228.168.9", "185.228.168.10", "185.228.169.9", "185.228.169.11", // CleanBrowsing without the family filter
	"223.5.5.5", "223.6.6.6", "1.12.12.12", "1.12.12.21", "120.53.53.53", // AliDNS, DNSPod
	"45.11.45.11", "194.0.5.3", // dns.sb, dns4all
}

var dohV6 = []string{
	"2001:4860:4860::/64",                                                 // Google
	"2606:4700:4700::/64", "2606:4700::6810:f8f9", "2606:4700::6810:f9f9", // Cloudflare
	"2620:fe::/48",                                                                                   // Quad9
	"2620:119:35::/48", "2620:119:53::/48", "2620:119:fc::/48", "2620:0:ccc::/48", "2620:0:ccd::/48", // OpenDNS
	"2a10:50c0::/64",                   // AdGuard
	"2a07:a8c0::/32", "2a07:a8c1::/32", // NextDNS
	"2606:1a40::/48", "2606:1a40:1::/48", // Control D
	"2a07:e340::/64",                       // Mullvad
	"2a0d:2a00:1::/48", "2a0d:2a00:2::/48", // CleanBrowsing, which the app only reaches over IPv4
}
