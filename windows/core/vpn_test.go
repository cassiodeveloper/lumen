package core

import (
	"context"
	"errors"
	"net"
	"testing"

	"github.com/miekg/dns"
)

func ipOf(r *dns.Msg) string {
	for _, rr := range r.Answer {
		if a, ok := rr.(*dns.A); ok {
			return a.A.String()
		}
	}
	return dns.RcodeToString[r.Rcode]
}

func TestWorkVPN(t *testing.T) {
	e, _ := testEngine(t)
	outside := map[string]string{"good.example": "9.9.9.1", "app.corp.example": "9.9.9.1"}
	inside := map[string]string{
		"wiki.corp.example": "10.1.2.3", "intranet": "10.1.2.4", "files.other.example": "10.1.2.5",
		"newporn.example": "45.0.0.1", "good.example": "45.0.0.2", "bad.example": "10.6.6.6",
		"www.google.com": "45.0.0.3", "app.corp.example": "45.0.0.4", "hidden.corp.example": "45.0.0.5",
	}
	down := false
	from := func(t map[string]string, m *dns.Msg) *dns.Msg {
		r := new(dns.Msg)
		r.SetReply(m)
		if ip := t[Normalize(m.Question[0].Name)]; ip != "" {
			r.Answer = []dns.RR{&dns.A{Hdr: hdr(m.Question[0].Name, dns.TypeA, 60), A: net.ParseIP(ip)}}
		} else {
			r.Rcode = dns.RcodeNameError // also how CleanBrowsing refuses a site
		}
		return r
	}
	google := e.Up
	e.Up = func(c context.Context, m *dns.Msg) (*dns.Msg, error) {
		if down {
			return nil, errors.New("down")
		}
		if m.Question[0].Name == "forcesafesearch.google.com." {
			return google(c, m)
		}
		return from(outside, m), nil
	}
	e.AskVPN = func(_ context.Context, m *dns.Msg, _ []string) (*dns.Msg, error) { return from(inside, m), nil }

	if g := ipOf(query(e, "wiki.corp.example", dns.TypeA)); g != "NXDOMAIN" {
		t.Fatal("company DNS used with the VPN off: " + g)
	}
	e.SetVPN(VPN{Servers: []string{"10.0.0.53"}, Suffixes: []string{"corp.example"}})
	for n, want := range map[string]string{
		"wiki.corp.example":   "10.1.2.3", // company name
		"intranet":            "10.1.2.4", // short name
		"files.other.example": "10.1.2.5", // company name outside the announced domain
		"newporn.example":     "NXDOMAIN", // refused by the family filter, VPN must not reopen
		"hidden.corp.example": "NXDOMAIN", // public address under the company domain, refused outside
		"app.corp.example":    "45.0.0.4", // company name with a public address
		"good.example":        "9.9.9.1",  // public site keeps coming from the family filter
		"bad.example":         "0.0.0.0",  // our lists always win
		"www.google.com":      "9.9.9.1",  // SafeSearch stays forced
	} {
		if g := ipOf(query(e, n, dns.TypeA)); g != want {
			t.Errorf("%s: got %s want %s", n, g, want)
		}
	}
	down = true
	if g := ipOf(query(e, "wiki.corp.example", dns.TypeA)); g != "10.1.2.3" {
		t.Error("company name must work when the filter is unreachable: " + g)
	}
	if g := ipOf(query(e, "good.example", dns.TypeA)); g != "SERVFAIL" {
		t.Error("unfiltered answer from the VPN: " + g)
	}
}

func TestSetVPNRefusesUnsafe(t *testing.T) {
	e, _ := testEngine(t)
	if v := e.SetVPN(VPN{Servers: []string{"103.86.96.100", "127.0.0.1", "fec0::1"}, Suffixes: []string{"corp.example"}}); len(v.Servers) != 0 || e.vpn.Load() != nil {
		t.Fatal("public VPN DNS accepted", v)
	}
	v := e.SetVPN(VPN{Servers: []string{"100.100.100.100", "10.0.0.1", "10.0.0.1"}, Suffixes: []string{"com", "", "corp.example."}})
	if len(v.Servers) != 2 || len(v.Suffixes) != 1 {
		t.Fatal(v)
	}
}

func TestWorkVPNServicesOpenConsumerClosed(t *testing.T) {
	bypass := set("tailscale.com", "gpcloudservice.com", "nordvpn.com", "vpn.azure.com")
	for n, want := range map[string]Verdict{"login.tailscale.com": WorkVPN, "x.gpcloudservice.com": WorkVPN,
		"g1.vpn.azure.com": WorkVPN, "nordvpn.com": BlockBypass, "eviltailscale.com": Forward} {
		if v := Decide(nil, bypass, n); v != want {
			t.Errorf("%s: %v want %v", n, v, want)
		}
	}
}
