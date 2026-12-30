// SPDX-License-Identifier: GPL-3.0-or-later
package core

import (
	"context"
	"errors"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/net/publicsuffix"
)

// VPN describes the company network while a work VPN is connected.
type VPN struct {
	Servers  []string // the company's DNS, private addresses only
	Suffixes []string // the company's own domains, e.g. corp.example.com
}

var cgnat = net.IPNet{IP: net.IPv4(100, 64, 0, 0).To4(), Mask: net.CIDRMask(10, 32)}

// Internal reports whether ip can only live inside a private network.
func Internal(ip net.IP) bool { return ip.IsPrivate() || cgnat.Contains(ip) }

// SetVPN keeps only what is safe to use. Public DNS servers are what consumer
// VPNs hand out, and a suffix like "com" or "com.br" would hand the whole web to the VPN.
func (e *Engine) SetVPN(v VPN) (used VPN) {
	for _, s := range v.Servers {
		if ip := net.ParseIP(s); ip != nil && ip.To4() != nil && Internal(ip) && !slices.Contains(used.Servers, s) {
			used.Servers = append(used.Servers, s)
		}
	}
	for _, s := range v.Suffixes {
		if s = Normalize(s); ownable(s) && !slices.Contains(used.Suffixes, s) {
			used.Suffixes = append(used.Suffixes, s)
		}
	}
	if len(used.Servers) == 0 {
		e.vpn.Store(nil)
		return VPN{}
	}
	e.vpn.Store(&used)
	return used
}

// ownable reports whether one company can own the domain s: "corp.example.com"
// yes, "com.br" or "github.io" no.
func ownable(s string) bool {
	ps, _ := publicsuffix.PublicSuffix(s)
	return strings.Contains(s, ".") && s != ps
}

func (e *Engine) workUp(ctx context.Context, m *dns.Msg) (*dns.Msg, error) {
	return e.away(ctx, m, 1)
}

// resolve handles names that passed the lists. The family filter decides about
// the public internet; the company DNS only adds what lives inside the company.
func (e *Engine) resolve(m, r *dns.Msg, name string) *dns.Msg {
	v := e.vpn.Load()
	if v == nil {
		return e.pass(m, r)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	own := strings.HasSuffix(name, ".in-addr.arpa") || !strings.Contains(name, ".")
	for _, s := range v.Suffixes {
		own = own || under(name, s)
	}
	if own {
		if a, err := e.AskVPN(ctx, m, v.Servers); err == nil && a.Rcode == dns.RcodeSuccess && len(a.Answer) > 0 &&
			(strings.HasSuffix(name, ".in-addr.arpa") || onlyInternal(a) || !strings.Contains(name, ".") || e.publicOK(m)) {
			return e.finish(m, r, a, nil)
		}
	}
	a, err := e.ask(m)
	if err == nil && a.Rcode != dns.RcodeNameError {
		return e.finish(m, r, a, nil)
	}
	// Either the name does not exist outside, or the family filter refused it. A
	// private address tells them apart: adult sites are never on the company network.
	if !own {
		if in, err2 := e.AskVPN(ctx, m, v.Servers); err2 == nil && onlyInternal(in) {
			return e.finish(m, r, in, nil)
		}
	}
	return e.finish(m, r, a, err)
}

// publicOK lets a company name with a public address through only when the
// family filter does not refuse the same name.
func (e *Engine) publicOK(m *dns.Msg) bool {
	a, err := e.ask(m)
	if err != nil {
		return false
	}
	for _, rr := range a.Answer {
		switch x := rr.(type) {
		case *dns.A:
			if x.A.IsUnspecified() {
				return false
			}
		case *dns.AAAA:
			if x.AAAA.IsUnspecified() {
				return false
			}
		}
	}
	return a.Rcode == dns.RcodeSuccess
}

// onlyInternal is true when there is an address and every one is private.
func onlyInternal(m *dns.Msg) bool {
	n := 0
	for _, rr := range m.Answer {
		var ip net.IP
		switch x := rr.(type) {
		case *dns.A:
			ip = x.A
		case *dns.AAAA:
			ip = x.AAAA
		case *dns.CNAME:
			continue
		default:
			return false
		}
		if !Internal(ip) {
			return false
		}
		n++
	}
	return n > 0
}

func askPlain(ctx context.Context, m *dns.Msg, servers []string) (r *dns.Msg, err error) {
	err = errors.New("VPN sem DNS")
	for _, s := range servers {
		for _, proto := range []string{"udp", "tcp"} {
			c := dns.Client{Net: proto, Timeout: 1500 * time.Millisecond}
			r, _, err = c.ExchangeContext(ctx, m, net.JoinHostPort(s, "53"))
			if err == nil && !r.Truncated {
				return r, nil
			}
			if err != nil {
				break
			}
		}
	}
	return nil, err
}
