package core

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/miekg/dns"
)

func set(n ...string) Set {
	var h []uint64
	for _, s := range n {
		h = append(h, Hash(s))
	}
	return MakeSet(h)
}

func testEngine(t *testing.T) (*Engine, *atomic.Int32) {
	e := New(t.TempDir())
	e.lists.Store(&lists{set("bad.example", "xxx"), set("vpn.example")})
	hits := new(atomic.Int32)
	e.OnAdult = func() { hits.Add(1) }
	e.Up = func(_ context.Context, m *dns.Msg) (*dns.Msg, error) {
		r := new(dns.Msg)
		r.SetReply(m)
		q := m.Question[0]
		switch {
		case q.Name == "down.example.":
			return nil, errors.New("down")
		case q.Name == "alias.example.":
			r.Answer = append(r.Answer, &dns.CNAME{Hdr: hdr(q.Name, dns.TypeCNAME, 60), Target: "cdn.bad.example."})
		case q.Qtype == dns.TypeA:
			r.Answer = append(r.Answer, &dns.A{Hdr: hdr(q.Name, dns.TypeA, 60), A: net.IPv4(9, 9, 9, 1)})
		case q.Qtype == dns.TypeHTTPS:
			r.Answer = append(r.Answer, &dns.HTTPS{SVCB: dns.SVCB{Hdr: hdr(q.Name, dns.TypeHTTPS, 60), Priority: 1, Target: "."}})
		}
		return r, nil
	}
	return e, hits
}

func query(e *Engine, n string, t uint16) *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(n), t)
	return e.Answer(m)
}

func TestParseLine(t *testing.T) {
	for in, want := range map[string]string{
		"0.0.0.0 Bad.Example # x": "bad.example", "*.bad.example": "bad.example",
		"||bad.example^": "bad.example", "||bad.example^$third": "", "# c": "", "! c": "",
		"127.0.0.1 localhost": "", "1.2.3.4": "", "bad.example.": "bad.example", "a..b": "",
	} {
		if g := ParseLine(in); g != want {
			t.Errorf("%q: got %q want %q", in, g, want)
		}
	}
}

func TestSuffixMatch(t *testing.T) {
	s := set("bad.example", "xxx")
	for n, want := range map[string]bool{"bad.example": true, "a.b.bad.example": true,
		"notbad.example": false, "example": false, "any.xxx": true} {
		if s.Match(n) != want {
			t.Errorf("%s: want %v", n, want)
		}
	}
}

func TestAnswers(t *testing.T) {
	e, hits := testEngine(t)
	r := query(e, "WWW.Bad.Example", dns.TypeA)
	if len(r.Answer) != 1 || !r.Answer[0].(*dns.A).A.IsUnspecified() || hits.Load() != 1 {
		t.Fatalf("adult A not blocked: %v hits=%d", r, hits.Load())
	}
	if r = query(e, "bad.example", dns.TypeHTTPS); len(r.Answer) != 0 {
		t.Fatal("adult HTTPS record leaked")
	}
	if r = query(e, "alias.example", dns.TypeA); !r.Answer[0].(*dns.A).A.IsUnspecified() {
		t.Fatal("alias of adult site not blocked")
	}
	for _, n := range []string{"vpn.example", "mask.icloud.com", "use-application-dns.net", "mozilla.cloudflare-dns.com"} {
		if r = query(e, n, dns.TypeA); r.Rcode != dns.RcodeNameError {
			t.Errorf("%s: bypass open", n)
		}
	}
	if r = query(e, "good.example", dns.TypeA); r.Answer[0].(*dns.A).A.String() != "9.9.9.1" {
		t.Fatal("good site broken")
	}
	if r = query(e, "down.example", dns.TypeA); r.Rcode != dns.RcodeServerFailure {
		t.Fatal("upstream failure must fail closed")
	}
	// Names the lists cannot hold still go through the family filter only.
	if r = query(e, "we ird.example", dns.TypeA); len(r.Answer) != 1 {
		t.Fatal("odd name should be forwarded")
	}
}

func TestSafeSearch(t *testing.T) {
	e, _ := testEngine(t)
	r := query(e, "www.google.com.br", dns.TypeA)
	if len(r.Answer) != 2 || r.Answer[0].(*dns.CNAME).Target != "forcesafesearch.google.com." {
		t.Fatalf("google: %v", r)
	}
	if r = query(e, "www.google.com", dns.TypeHTTPS); len(r.Answer) != 0 {
		t.Fatal("HTTPS record skips SafeSearch")
	}
	for n, want := range map[string]bool{"google.pl": true, "mail.google.com": false,
		"google.com.evil.com": false, "google.com": true, "bing.com": true} {
		if (SafeSearchTarget(n) != "") != want {
			t.Errorf("%s want %v", n, want)
		}
	}
}

func TestHubName(t *testing.T) {
	e, _ := testEngine(t)
	if r := query(e, "lumen.local", dns.TypeA); len(r.Answer) != 0 {
		t.Fatal("no hub yet")
	}
	e.SetHub("192.168.1.9", Key{})
	if r := query(e, "lumen.local", dns.TypeA); r.Answer[0].(*dns.A).A.String() != "192.168.1.9" {
		t.Fatal("hub name")
	}
}

func TestHubDownFallsBack(t *testing.T) {
	e := New(t.TempDir())
	m := new(dns.Msg)
	m.SetQuestion("a.example.", dns.TypeA)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a := new(dns.Msg)
		a.SetReply(m)
		a.Id = 0
		a.Answer = []dns.RR{&dns.A{Hdr: hdr("a.example.", dns.TypeA, 60), A: net.IPv4(9, 9, 9, 2)}}
		b, _ := a.Pack()
		_, _ = w.Write(b)
	}))
	defer srv.Close()
	defer func(d []DoH) { FamilyDoH = d }(FamilyDoH)
	FamilyDoH = []DoH{{URL: "http://127.0.0.1:1/x"}, {URL: srv.URL}}
	e.doh = []*http.Client{http.DefaultClient, http.DefaultClient}
	e.SetHub("127.0.0.77", testKey()) // nobody there
	r, err := e.forward(context.Background(), m)
	if err != nil || r.Id != m.Id || r.Answer[0].(*dns.A).A.String() != "9.9.9.2" {
		t.Fatalf("%v %v", r, err)
	}
}

func TestSaveLoadAndCorruption(t *testing.T) {
	p := filepath.Join(t.TempDir(), "l.bin")
	if err := SaveSet(p, set("a.example", "b.example")); err != nil {
		t.Fatal(err)
	}
	s, err := LoadSet(p)
	if err != nil || !s.Match("x.a.example") {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p)
	b[0] ^= 1
	_ = os.WriteFile(p, b, 0o644)
	if _, err = LoadSet(p); err == nil {
		t.Fatal("corruption accepted")
	}
}

func TestUpdateKeepsOldOnFailure(t *testing.T) {
	big := strings.Builder{}
	for i := 0; i < 1500; i++ {
		big.WriteString("s" + strings.Repeat("x", i%40) + string(rune('a'+i%26)) + ".n" + strings.Repeat("y", i/40) + ".example\n")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/fail" {
			w.WriteHeader(500)
			return
		}
		_, _ = w.Write([]byte(big.String()))
	}))
	defer srv.Close()
	defer func(a, b []string) { AdultLists, BypassLists = a, b }(AdultLists, BypassLists)
	AdultLists, BypassLists = []string{srv.URL + "/ok", srv.URL + "/fail"}, []string{srv.URL + "/ok"}
	e, _ := testEngine(t)
	if err := e.Update(context.Background()); err == nil {
		t.Fatal("failure must be reported")
	}
	if r := query(e, "bad.example", dns.TypeA); !r.Answer[0].(*dns.A).A.IsUnspecified() {
		t.Fatal("failed source dropped old entries")
	}
	if n, _ := e.Counts(); n < 1000 {
		t.Fatalf("new entries missing: %d", n)
	}
}

func TestListReserve(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/main/") {
			w.WriteHeader(404)
			return
		}
		_, _ = w.Write([]byte("fresh.example\n"))
	}))
	defer srv.Close()
	defer func(a, b []string, m map[string]string) { AdultLists, BypassLists, reserves = a, b, m }(AdultLists, BypassLists, reserves)
	reserves = map[string]string{srv.URL + "/main/": srv.URL + "/reserve/"}
	AdultLists, BypassLists = []string{srv.URL + "/main/a"}, []string{srv.URL + "/other"}
	e, _ := testEngine(t)
	if err := e.Update(context.Background()); err != nil {
		t.Fatal(err)
	}
	if r := query(e, "fresh.example", dns.TypeA); !r.Answer[0].(*dns.A).A.IsUnspecified() {
		t.Fatal("the reserve was not used")
	}
}

func TestListenRealSockets(t *testing.T) {
	e, _ := testEngine(t)
	addrs := []string{"127.0.0.1:15353"}
	if l, err := net.Listen("tcp", "[::1]:0"); err == nil { // not every build box has IPv6
		l.Close()
		addrs = append(addrs, "[::1]:15353")
	}
	stop, err := e.Listen(addrs...)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	for _, n := range []string{"udp", "tcp"} {
		for _, a := range addrs {
			m := new(dns.Msg)
			m.SetQuestion("bad.example.", dns.TypeA)
			r, _, err := (&dns.Client{Net: n}).Exchange(m, a)
			if err != nil || !r.Answer[0].(*dns.A).A.IsUnspecified() {
				t.Fatalf("%s %s: %v %v", n, a, r, err)
			}
		}
	}
	if _, err := e.Listen("127.0.0.1:15353"); err == nil {
		t.Fatal("port conflict must be an error")
	}
}
