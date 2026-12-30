package core

import (
	"context"
	"os"
	"testing"

	"github.com/miekg/dns"
)

// Real lists and real family filter. Runs only when asked: LUMEN_LIVE=1.
func TestLive(t *testing.T) {
	if os.Getenv("LUMEN_LIVE") == "" {
		t.Skip("LUMEN_LIVE not set")
	}
	e := New(t.TempDir())
	e.Logf = t.Logf
	if err := e.Update(context.Background()); err != nil {
		t.Log("update:", err)
	}
	a, b := e.Counts()
	t.Logf("adult=%d bypass=%d", a, b)
	l := e.lists.Load()
	for _, n := range []string{"wikipedia.org", "google.com", "youtube.com", "github.com", "whatsapp.com", "netflix.com", "allegro.pl", "globo.com", "mercadolivre.com.br", "microsoft.com", "windowsupdate.com", "apple.com", "vatican.va", "claude.ai"} {
		if v := Decide(l.adult, l.bypass, n); v != Forward && v != SafeSearch {
			t.Errorf("%s blocked: %v", n, v)
		}
	}
	for _, n := range []string{"pornhub.com", "xvideos.com", "www.xnxx.com", "onlyfans.com"} {
		if v := Decide(l.adult, l.bypass, n); v != BlockAdult {
			t.Errorf("%s open: %v", n, v)
		}
	}
	r := query(e, "wikipedia.org", dns.TypeA)
	t.Log(dns.RcodeToString[r.Rcode], r.Answer)
}
