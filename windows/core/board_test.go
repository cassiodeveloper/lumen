package core

import (
	"context"
	"os"
	"testing"

	"github.com/miekg/dns"
)

// Talks to a real (or emulated) LUMEN: LUMEN_IP=127.0.0.1 LUMEN_CODE=... go test -run Board ./core
func TestBoard(t *testing.T) {
	ip, code := os.Getenv("LUMEN_IP"), os.Getenv("LUMEN_CODE")
	if ip == "" {
		t.Skip("set LUMEN_IP and LUMEN_CODE")
	}
	k, err := KeyFromCode(code)
	if err != nil {
		t.Fatal(err)
	}
	About = "0.1.7 PC-TESTE"
	if _, err := k.Probe(context.Background(), ip); err != nil {
		t.Fatal(err)
	}
	e, _ := testEngine(t)
	e.Up = e.forward
	e.SetHub(ip, k)
	for range 50 {
		if r := query(e, "wikipedia.org", dns.TypeA); len(r.Answer) == 0 || e.hubRest.Load() != 0 || e.hubMiss.Load() != 0 {
			t.Fatal(r, e.hubRest.Load())
		}
	}
	other, _ := KeyFromCode("AAAA-AAAA-AAAA")
	if _, err := other.Probe(context.Background(), ip); err == nil {
		t.Fatal("wrong code accepted")
	}
}
