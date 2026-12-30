package core

import (
	"bytes"
	"testing"

	"github.com/miekg/dns"
)

func TestNonceAlwaysGrows(t *testing.T) {
	last := make([]byte, 12)
	for range 10000 {
		n := newNonce()
		if len(n) != 12 || bytes.Compare(n[:8], last[:8]) <= 0 {
			t.Fatalf("%x after %x", n, last)
		}
		last = n
	}
}

func rrs(t *testing.T, s ...string) *dns.Msg {
	t.Helper()
	m := new(dns.Msg)
	for _, x := range s {
		rr, err := dns.NewRR(x)
		if err != nil {
			t.Fatal(err)
		}
		m.Answer = append(m.Answer, rr)
	}
	return m
}

func TestPointsHomeEveryWay(t *testing.T) {
	for s, want := range map[string]bool{
		`a. 1 IN A 192.168.1.1`:                                   true,
		`a. 1 IN A 100.64.0.1`:                                    true,
		`a. 1 IN A 100.128.0.1`:                                   false,
		`a. 1 IN A 0.0.0.0`:                                       false,
		`a. 1 IN AAAA fd00::1`:                                    true,
		`a. 1 IN AAAA ::1`:                                        true,
		`a. 1 IN AAAA ::`:                                         false,
		`a. 1 IN AAAA 64:ff9b::c0a8:101`:                          true,
		`a. 1 IN AAAA 64:ff9b::808:808`:                           false,
		`a. 1 IN AAAA 2002:c0a8:101::1`:                           true,
		`a. 1 IN AAAA 2002:808:808::1`:                            false,
		`a. 1 IN HTTPS 1 . alpn=h2 ipv4hint=192.168.1.1`:          true,
		`a. 1 IN HTTPS 1 . alpn=h2 ipv4hint=8.8.8.8,10.0.0.1`:     true,
		`a. 1 IN HTTPS 1 . ipv6hint=fe80::1`:                      true,
		`a. 1 IN SVCB 1 b. ipv4hint=127.0.0.1`:                    true,
		`a. 1 IN HTTPS 1 . ipv4hint=8.8.8.8 ipv6hint=2606:4700::`: false,
	} {
		if got := pointsHome(rrs(t, s)); got != want {
			t.Errorf("%s: %v", s, got)
		}
	}
}

func TestAliasByHTTPS(t *testing.T) {
	e, _ := testEngine(t)
	q := new(dns.Msg)
	q.SetQuestion("innocent.example.", dns.TypeHTTPS)
	bad := set("alias-adult.example")
	e.lists.Store(&lists{bad, Set{}})
	r := new(dns.Msg)
	r.SetReply(q)
	before := e.Blocked.Load()
	if a := e.finish(q, r, rrs(t, `innocent.example. 1 IN HTTPS 0 www.alias-adult.example.`), nil); len(a.Answer) != 0 || e.Blocked.Load() != before+1 {
		t.Fatal(a)
	}
}

func TestOwnable(t *testing.T) {
	for s, want := range map[string]bool{"corp.example.com": true, "empresa.com.br": true, "corp.local": true,
		"com": false, "com.br": false, "co.uk": false, "github.io": false, "local": false} {
		if ownable(s) != want {
			t.Error(s)
		}
	}
}
