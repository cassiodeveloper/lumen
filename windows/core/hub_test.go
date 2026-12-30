package core

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func testKey() Key {
	k, err := KeyFromCode("abcd efgh-JKLM")
	if err != nil {
		panic(err)
	}
	return k
}

// fakeHub is the firmware's side of the sealed channel. f returns nil to stay silent.
func fakeHub(t *testing.T, k Key, f func(*dns.Msg) *dns.Msg) *hub {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		b := make([]byte, 4096)
		for {
			n, from, err := pc.ReadFrom(b)
			if err != nil {
				return
			}
			if n < 36 || string(b[:4]) != "LMN1" || !bytes.Equal(b[4:8], k.id[:]) {
				t.Errorf("not a sealed question: %q", b[:n])
				continue
			}
			p, err := gcm(k.ask).Open(nil, b[8:20], b[20:n], b[:20])
			m := new(dns.Msg)
			if err != nil || m.Unpack(p) != nil {
				continue
			}
			r := f(m)
			if r == nil {
				continue
			}
			w, _ := r.Pack()
			nonce := bytes.Repeat([]byte{7}, 12)
			aad := append(append([]byte("LMN2"), k.id[:]...), b[8:20]...)
			_, _ = pc.WriteTo(gcm(k.ans).Seal(append([]byte("LMN2"), nonce...), nonce, w, aad), from)
		}
	}()
	return &hub{"127.0.0.1", pc.LocalAddr().String(), k}
}

func TestSealMatchesTheFirmware(t *testing.T) {
	// computed apart, with Python's hashlib: PBKDF2-HMAC-SHA256(code, "LUMEN-PAIR-1", 4096)
	k := testKey()
	if g := hex.EncodeToString(append(k.id[:], k.ask[:4]...)); g != "80cfd6982125ac4d" {
		t.Fatal(g)
	}
	for _, bad := range []string{"", "ABCD-EFGH-JKL", "ABCD-EFGH-JKL0", "ABCD-EFGH-JKLMN"} {
		if _, err := KeyFromCode(bad); err == nil {
			t.Fatal("accepted " + bad)
		}
	}
}

func TestOnlyOurHubIsHeard(t *testing.T) {
	yes := func(m *dns.Msg) *dns.Msg { return new(dns.Msg).SetReply(m) }
	m := new(dns.Msg).SetQuestion("a.example.", dns.TypeA)
	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()
	k := testKey()
	if _, err := k.Exchange(ctx, fakeHub(t, k, yes).addr, m); err != nil {
		t.Fatal(err)
	}
	liar := k
	liar.ans[0] ^= 1
	if _, err := k.Exchange(ctx, fakeHub(t, liar, yes).addr, m); err == nil {
		t.Fatal("an answer sealed with another key was taken")
	}
}

func TestProbe(t *testing.T) {
	for txt, want := range map[string]bool{"catholic=1": true, "catholic=0": false} {
		m := new(dns.Msg).SetQuestion(profileName, dns.TypeTXT)
		m.Response, m.Answer = true, []dns.RR{&dns.TXT{Hdr: hdr(profileName, dns.TypeTXT, 0), Txt: []string{txt}}}
		_ = m
		k := testKey()
		h := fakeHub(t, k, func(q *dns.Msg) *dns.Msg {
			r := new(dns.Msg).SetReply(q)
			r.Answer = m.Answer
			return r
		})
		if got, err := k.probe(context.Background(), h.addr); err != nil || got != want {
			t.Fatal(txt, got, err)
		}
	}
}

func TestProbeTellsTheVersion(t *testing.T) {
	defer func(s string) { About = s }(About)
	About = "0.1.7 PC-ANA"
	got := make(chan string, 9)
	h := fakeHub(t, testKey(), func(q *dns.Msg) *dns.Msg {
		if o := q.IsEdns0(); o != nil && len(o.Option) == 1 {
			if l, ok := o.Option[0].(*dns.EDNS0_LOCAL); ok && l.Code == 65001 { // LUMEN_EDNS_APP in the firmware
				got <- string(l.Data)
			}
		}
		r := new(dns.Msg).SetReply(q)
		r.Answer = []dns.RR{&dns.TXT{Hdr: hdr(profileName, dns.TypeTXT, 0), Txt: []string{"catholic=0"}}}
		return r
	})
	if _, err := testKey().probe(context.Background(), h.addr); err != nil || len(got) != 1 {
		t.Fatal(len(got), err)
	}
	if s := <-got; s != About {
		t.Fatal(s)
	}
}

func TestRebinding(t *testing.T) {
	e, _ := testEngine(t)
	var ip string
	e.Up = func(_ context.Context, m *dns.Msg) (*dns.Msg, error) {
		r := new(dns.Msg).SetReply(m)
		if a := net.ParseIP(ip); a.To4() != nil && m.Question[0].Qtype == dns.TypeA {
			r.Answer = []dns.RR{&dns.A{Hdr: hdr(m.Question[0].Name, dns.TypeA, 1), A: a}}
		} else {
			r.Answer = []dns.RR{&dns.AAAA{Hdr: hdr(m.Question[0].Name, dns.TypeAAAA, 1), AAAA: a}}
		}
		return r, nil
	}
	for _, c := range []struct {
		ip   string
		t    uint16
		open bool
	}{{"192.168.1.50", 1, false}, {"127.0.0.1", 1, false}, {"10.1.1.1", 1, false}, {"169.254.1.1", 1, false}, {"0.1.2.3", 1, false},
		{"0.0.0.0", 1, true}, {"8.8.8.8", 1, true}, {"fe80::1", 28, false}, {"fd00::1", 28, false}, {"::1", 28, false},
		{"::ffff:192.168.1.1", 28, false}, {"::", 28, true}, {"2606:4700::1", 28, true}} {
		ip = c.ip
		if r := query(e, "evil.example", c.t); (len(r.Answer) == 1) != c.open {
			t.Error(c.ip, r.Answer)
		}
	}
	ip = "192.168.1.50"
	if r := query(e, "1-2.x.plex.direct", dns.TypeA); len(r.Answer) != 1 {
		t.Error("plex")
	}
	e.SetVPN(VPN{Servers: []string{"10.0.0.2"}})
	e.AskVPN = func(context.Context, *dns.Msg, []string) (*dns.Msg, error) { return nil, errors.New("x") }
	if r := query(e, "intranet.example", dns.TypeA); len(r.Answer) != 1 {
		t.Error("company name with the VPN up")
	}
}

func TestUnlinkedHubHearsNothing(t *testing.T) {
	e, _ := testEngine(t)
	defer func(d []DoH) { FamilyDoH = d }(FamilyDoH)
	FamilyDoH = []DoH{{URL: "http://127.0.0.1:1/x"}}
	e.Up = e.forward
	h := fakeHub(t, Key{}, func(*dns.Msg) *dns.Msg { t.Error("asked"); return nil })
	h.key = Key{}
	e.hub.Store(h)
	query(e, "bad.example", dns.TypeA)
	query(e, "good.example", dns.TypeA)
	if r := query(e, "lumen.local", dns.TypeA); len(r.Answer) != 1 {
		t.Error("the panel must still open")
	}
	time.Sleep(50 * time.Millisecond)
}

func TestHubCountsLocalBlocks(t *testing.T) {
	e, hits := testEngine(t)
	seen := make(chan string, 9)
	h := fakeHub(t, testKey(), func(m *dns.Msg) *dns.Msg {
		seen <- m.Question[0].Name
		r := new(dns.Msg).SetReply(m) // a hub that would open it
		r.Answer = []dns.RR{&dns.A{Hdr: hdr(m.Question[0].Name, dns.TypeA, 60), A: net.IPv4(6, 6, 6, 6)}}
		return r
	})
	got := func() string {
		select {
		case n := <-seen:
			return n
		case <-time.After(300 * time.Millisecond):
			return ""
		}
	}

	query(e, "bad.example", dns.TypeA)
	if n := got(); n != "" {
		t.Fatalf("away from home, but told %q", n)
	}
	e.hub.Store(h)
	if r := query(e, "www.bad.example", dns.TypeA); !r.Answer[0].(*dns.A).A.IsUnspecified() {
		t.Fatal("the hub must not open a local block")
	}
	if n := got(); n != "www.bad.example." {
		t.Fatalf("adult: hub heard %q", n)
	}
	if r := query(e, "vpn.example", dns.TypeA); r.Rcode != dns.RcodeNameError {
		t.Fatal("bypass open")
	}
	if n := got(); n != "vpn.example." {
		t.Fatalf("bypass: hub heard %q", n)
	}
	if r := query(e, SelfTest+"bad.example", dns.TypeA); !r.Answer[0].(*dns.A).A.IsUnspecified() {
		t.Fatal("self test open")
	}
	if n := got(); n != "" {
		t.Fatalf("self test reached the panel: %q", n)
	}
	if hits.Load() != 3 {
		t.Fatalf("help page: %d", hits.Load())
	}
}

func TestSilentHubNeverDelaysABlock(t *testing.T) {
	e, _ := testEngine(t)
	pc, err := net.ListenPacket("udp", "127.0.0.1:0") // hears and never answers
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	e.hub.Store(&hub{"127.0.0.1", pc.LocalAddr().String(), testKey()})
	start := time.Now()
	for range 500 {
		if r := query(e, "bad.example", dns.TypeA); !r.Answer[0].(*dns.A).A.IsUnspecified() {
			t.Fatal("open")
		}
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("waited for the hub: %v", d)
	}
	if n := len(e.telling); n > 8 {
		t.Fatalf("%d notices piled up", n)
	}
}

func TestOneSlowNameKeepsTheHub(t *testing.T) {
	e, _ := testEngine(t)
	defer func(d []DoH) { FamilyDoH = d }(FamilyDoH)
	FamilyDoH = []DoH{{URL: "http://127.0.0.1:1/x"}} // nobody there
	e.Up = e.forward
	blocks := make(chan string, 9)
	e.hub.Store(fakeHub(t, testKey(), func(m *dns.Msg) *dns.Msg { // answers blocks, hangs on "slow"
		if n := m.Question[0].Name; n != "slow.example." {
			blocks <- n
			return new(dns.Msg).SetReply(m)
		}
		return nil
	}))
	query(e, "slow.example", dns.TypeA)
	if e.hubRest.Load() != 0 {
		t.Fatal("one slow name sent us away from the hub")
	}
	query(e, "slow.example", dns.TypeA)
	query(e, "slow.example", dns.TypeA)
	if e.hubRest.Load() == 0 {
		t.Fatal("a silent hub must be skipped for a while")
	}
	query(e, "bad.example", dns.TypeA)
	select {
	case <-blocks:
	case <-time.After(time.Second):
		t.Fatal("blocks must be counted even while the hub rests")
	}
}
