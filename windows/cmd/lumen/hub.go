// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/miekg/dns"

	"lumen.local/agent/core"
)

// Hub is the LUMEN box this computer is tied to.
type Hub struct {
	IP string `json:"ip"`
	// Key proves the box is ours. Installs older than 0.1.5 have none: they use
	// the street filter until someone types the code.
	Key core.Key `json:"key,omitempty"`
	// Net is the MAC of the home router. On any other network we do not even
	// look for the LUMEN, so nobody there learns that this computer has one.
	Net string `json:"net,omitempty"`
	// MAC is how versions before 0.1.5 knew the box. Still written, because a
	// failed upgrade puts the old program back.
	MAC string `json:"mac,omitempty"`
}

// locate returns where our LUMEN is and the profile set on it, or "" when this
// is not the home network or the box does not prove who it is. gws are the
// routers of the networks we are on.
func locate(h *Hub, gws []string, probe func(ip string) (bool, error), find func() (string, error)) (ip string, catholic bool) {
	if h == nil || !h.Key.Valid() || h.Net == "" || !slices.Contains(gws, h.Net) {
		return "", false
	}
	if c, err := probe(h.IP); err == nil {
		return h.IP, c
	}
	ip, err := find() // the router may have given it a new address
	if err != nil || ip == h.IP {
		return "", false
	}
	if c, err := probe(ip); err == nil {
		return ip, c
	}
	return "", false
}

// findHub asks the local network for lumen.local (one-shot mDNS, unicast reply).
func findHub() (string, error) {
	m := new(dns.Msg)
	m.SetQuestion("lumen.local.", dns.TypeA)
	m.RecursionDesired = false
	m.Question[0].Qclass |= 1 << 15
	b, err := m.Pack()
	if err != nil {
		return "", err
	}
	c, err := net.ListenPacket("udp4", ":0")
	if err != nil {
		return "", err
	}
	defer c.Close()
	to := &net.UDPAddr{IP: net.IPv4(224, 0, 0, 251), Port: 5353}
	buf := make([]byte, 1500)
	for range 3 {
		if _, err = c.WriteTo(b, to); err != nil {
			return "", err
		}
		_ = c.SetReadDeadline(time.Now().Add(time.Second))
		for {
			n, _, err := c.ReadFrom(buf)
			if err != nil {
				break
			}
			r := new(dns.Msg)
			if r.Unpack(buf[:n]) != nil {
				continue
			}
			for _, rr := range r.Answer {
				if a, ok := rr.(*dns.A); ok && dns.CanonicalName(a.Hdr.Name) == "lumen.local." {
					return a.A.String(), nil
				}
			}
		}
	}
	return "", errors.New("nenhum LUMEN respondeu nesta rede")
}

// isLumen checks that the box at ip answers like a LUMEN panel.
func isLumen(ip string) bool {
	c := http.Client{Timeout: 4 * time.Second, Transport: &http.Transport{}}
	r, err := c.Get("http://" + ip + "/api/status")
	if err != nil {
		return false
	}
	defer r.Body.Close()
	var s struct {
		Version string `json:"version"`
		Lockout *int   `json:"lockout"`
	}
	return json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&s) == nil && s.Version != "" && s.Lockout != nil
}

// exceptIPs lists every IPv4 address but the given ones, in the range form
// Windows Firewall takes. Anything that is not IPv4 is ignored, never opened.
func exceptIPs(ips ...string) string {
	var open []netip.Addr
	for _, s := range ips {
		if a, err := netip.ParseAddr(s); err == nil && a.Is4() {
			open = append(open, a)
		}
	}
	slices.SortFunc(open, netip.Addr.Compare)
	from, end := netip.MustParseAddr("1.0.0.0"), netip.MustParseAddr("255.255.255.255")
	var out []string
	for _, a := range slices.Compact(open) {
		if a.Compare(from) > 0 {
			out = append(out, from.String()+"-"+a.Prev().String())
		}
		if a.Compare(from) >= 0 {
			from = a.Next()
		}
	}
	return strings.Join(append(out, from.String()+"-"+end.String()), ",")
}
