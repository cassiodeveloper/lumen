// SPDX-License-Identifier: GPL-3.0-or-later
package core

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

// DoH is a family filter reached by fixed IP, so it needs no DNS to start.
type DoH struct {
	URL string
	IPs []string
}

// CleanBrowsing first: same filter as the phone profile, stricter than Cloudflare.
var FamilyDoH = []DoH{
	{"https://doh.cleanbrowsing.org/doh/family-filter/", []string{"185.228.168.168", "185.228.169.168"}},
	{"https://family.cloudflare-dns.com/dns-query", []string{"1.1.1.3", "1.0.0.3"}},
}

// HaGeZi's lists: his GitHub account has been suspended more than once (all of it
// answers 404), so they come from his GitLab. The reserve is his other official
// mirror, which asks for at most one request an hour.
const (
	hagezi        = "https://gitlab.com/hagezi/mirror/-/raw/main/dns-blocklists/wildcard/"
	hageziReserve = "https://hagezi-mirror.dnsbunker.org/wildcard/"
)

// reserves: a list whose address starts with the key is also tried at the value.
var reserves = map[string]string{hagezi: hageziReserve}

var AdultLists = []string{
	"https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/porn-only/hosts",
	hagezi + "nsfw-onlydomains.txt",
	"https://nsfw.oisd.nl/domainswild",
}
var BypassLists = []string{
	hagezi + "doh-vpn-proxy-bypass-onlydomains.txt",
}

type lists struct{ adult, bypass Set }

type Engine struct {
	Dir     string // where the lists are kept
	OnAdult func() // called (never blocking) when an adult site is blocked
	Logf    func(string, ...any)
	Up      func(ctx context.Context, m *dns.Msg) (*dns.Msg, error) // tests replace it

	hub     atomic.Pointer[hub] // our LUMEN while we are at home, nil away
	hubRest atomic.Int64        // unix time until which a silent hub is skipped
	hubMiss atomic.Int32        // names in a row the hub did not answer
	telling chan struct{}       // limits the notices on their way to the hub
	vpn     atomic.Pointer[VPN] // work VPN that is up now, or nil
	// AskVPN sends one query to the company's DNS; tests replace it.
	AskVPN func(ctx context.Context, m *dns.Msg, servers []string) (*dns.Msg, error)
	lists  atomic.Pointer[lists]
	doh    []*http.Client

	Queries, Blocked, Failed atomic.Uint64
}

// hub is a LUMEN on this network. Without a key it only lends its address to
// lumen.local, for the panel: no question about any site ever goes to it.
type hub struct {
	ip, addr string
	key      Key
}

func New(dir string) *Engine {
	e := &Engine{Dir: dir, Logf: func(string, ...any) {}, OnAdult: func() {}, telling: make(chan struct{}, 8)}
	e.lists.Store(&lists{})
	e.Up = e.forward
	e.AskVPN = askPlain
	for _, d := range FamilyDoH {
		e.doh = append(e.doh, &http.Client{Timeout: 4 * time.Second, Transport: &http.Transport{
			ForceAttemptHTTP2: true, IdleConnTimeout: 90 * time.Second,
			DialContext: dialFixed(d.IPs),
		}})
	}
	return e
}

func dialFixed(ips []string) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, _ string) (c net.Conn, err error) {
		d := net.Dialer{Timeout: 1500 * time.Millisecond}
		for _, ip := range ips {
			if c, err = d.DialContext(ctx, "tcp", net.JoinHostPort(ip, "443")); err == nil {
				return c, nil
			}
		}
		return nil, err
	}
}

// SetHub tells the engine where our LUMEN is, or "" when away from home.
func (e *Engine) SetHub(ip string, key Key) {
	if ip == "" {
		e.hub.Store(nil)
		return
	}
	e.hub.Store(&hub{ip, net.JoinHostPort(ip, SealPort), key})
}

func (e *Engine) hubIP() net.IP {
	if h := e.hub.Load(); h != nil {
		return net.ParseIP(h.ip)
	}
	return nil
}

// forward only ever talks to family filters: the hub at home, DoH elsewhere.
func (e *Engine) forward(ctx context.Context, m *dns.Msg) (*dns.Msg, error) {
	if h := e.hub.Load(); h != nil && h.key.Valid() && time.Now().Unix() >= e.hubRest.Load() {
		r, err := h.key.Exchange(ctx, h.addr, m)
		if err == nil {
			e.hubMiss.Store(0)
		}
		if err == nil && r.Rcode != dns.RcodeServerFailure && !r.Truncated {
			return r, nil
		}
		// A full-tunnel VPN hides the home network: do not wait for it on every name.
		// One slow name is not enough, it can be the hub waiting for its own upstream.
		if err != nil && e.hubMiss.Add(1) >= 3 {
			e.hubMiss.Store(0)
			e.hubRest.Store(time.Now().Unix() + 30)
		}
	}
	return e.away(ctx, m, 0)
}

// away asks the family filters over the internet, starting at FamilyDoH[from].
func (e *Engine) away(ctx context.Context, m *dns.Msg, from int) (*dns.Msg, error) {
	q := m.Copy()
	q.Id = 0
	wire, err := q.Pack()
	if err != nil {
		return nil, err
	}
	for i, d := range FamilyDoH {
		if i < from {
			continue
		}
		var r *dns.Msg
		if r, err = e.askDoH(ctx, e.doh[i], d.URL, wire); err == nil {
			r.Id = m.Id
			return r, nil
		}
	}
	return nil, err
}

func (e *Engine) askDoH(ctx context.Context, c *http.Client, url string, wire []byte) (*dns.Msg, error) {
	req, err := http.NewRequestWithContext(ctx, "POST", url, bytes.NewReader(wire))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("DoH HTTP %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 65535))
	if err != nil {
		return nil, err
	}
	r := new(dns.Msg)
	return r, r.Unpack(b)
}

func (e *Engine) ServeDNS(w dns.ResponseWriter, m *dns.Msg) {
	r := e.Answer(m)
	if _, udp := w.LocalAddr().(*net.UDPAddr); udp {
		size := dns.MinMsgSize
		if o := m.IsEdns0(); o != nil && int(o.UDPSize()) > size {
			size = int(o.UDPSize())
		}
		r.Truncate(size)
	}
	_ = w.WriteMsg(r)
}

func (e *Engine) Answer(m *dns.Msg) *dns.Msg {
	r := new(dns.Msg)
	if len(m.Question) != 1 || m.Opcode != dns.OpcodeQuery {
		return r.SetRcode(m, dns.RcodeRefused)
	}
	e.Queries.Add(1)
	q := m.Question[0]
	name := Normalize(q.Name)
	r.SetReply(m)
	r.RecursionAvailable = true
	if name == "" { // root, or a name no list could match: let the family filter decide
		return e.pass(m, r)
	}
	l := e.lists.Load()
	switch Decide(l.adult, l.bypass, name) {
	case LocalHub:
		if ip := e.hubIP(); ip != nil && q.Qtype == dns.TypeA {
			r.Answer = []dns.RR{&dns.A{Hdr: hdr(q.Name, dns.TypeA, 60), A: ip}}
		}
		return r
	case BlockAdult:
		e.OnAdult()
		e.tellHub(name, q.Qtype)
		return e.block(r, q)
	case BlockBypass:
		e.tellHub(name, q.Qtype)
		e.Blocked.Add(1)
		return r.SetRcode(m, dns.RcodeNameError)
	case WorkVPN:
		// The hub and CleanBrowsing both refuse VPN names; Cloudflare Families does not.
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		a, err := e.workUp(ctx, m)
		return e.finish(m, r, a, err)
	case SafeSearch:
		// Other record types (HTTPS above all) would leak the unfiltered address.
		if q.Qtype != dns.TypeA && q.Qtype != dns.TypeAAAA {
			return r
		}
		t := dns.Fqdn(SafeSearchTarget(name))
		up := new(dns.Msg)
		up.SetQuestion(t, q.Qtype)
		a, err := e.ask(up)
		if err != nil {
			return r.SetRcode(m, dns.RcodeServerFailure)
		}
		if pointsHome(a) {
			return r.SetRcode(m, dns.RcodeServerFailure)
		}
		r.Answer = append([]dns.RR{&dns.CNAME{Hdr: hdr(q.Name, dns.TypeCNAME, 300), Target: t}}, a.Answer...)
		return r
	}
	return e.resolve(m, r, name)
}

// SelfTest starts the names used to check our own protection. They never reach
// the panel, where the family would take them for a real visit.
const SelfTest = "lumen-teste."

// tellHub asks the home LUMEN for a name already blocked here, so the panel
// counts it like a block from any other device. The answer is thrown away:
// nothing the hub says can open the site, and nobody waits for it.
func (e *Engine) tellHub(name string, qtype uint16) {
	h := e.hub.Load()
	if h == nil || !h.key.Valid() || strings.HasPrefix(name, SelfTest) {
		return
	}
	select {
	case e.telling <- struct{}{}:
	default: // a burst: losing a count is fine, piling up is not
		return
	}
	go func() {
		defer func() { <-e.telling }()
		m := new(dns.Msg)
		m.SetQuestion(dns.Fqdn(name), qtype)
		_, _ = h.key.Exchange(context.Background(), h.addr, m)
	}()
}

func (e *Engine) pass(m, r *dns.Msg) *dns.Msg {
	a, err := e.ask(m)
	return e.finish(m, r, a, err)
}

// finish is the last check every answer goes through, whoever gave it.
func (e *Engine) finish(m, r, a *dns.Msg, err error) *dns.Msg {
	if err != nil {
		e.Failed.Add(1)
		return r.SetRcode(m, dns.RcodeServerFailure)
	}
	l := e.lists.Load()
	for _, rr := range a.Answer {
		// An innocent name that is only an alias for an adult site.
		if t := aliasOf(rr); t != "" && l.adult.Match(t) {
			e.OnAdult()
			return e.block(r, m.Question[0])
		}
	}
	// A public name that points inside the house lets a web page reach the router
	// or the panel (DNS rebinding). With a work VPN up it is normal: company names.
	if e.vpn.Load() == nil && pointsHome(a) && !under(Normalize(m.Question[0].Name), "plex.direct") {
		return r.SetRcode(m, dns.RcodeNameError)
	}
	a.Id = m.Id
	return a
}

// aliasOf returns the name a record sends the browser to, "" when it is no alias.
func aliasOf(rr dns.RR) string {
	switch x := rr.(type) {
	case *dns.CNAME:
		return Normalize(x.Target)
	case *dns.HTTPS:
		return Normalize(x.Target)
	case *dns.SVCB:
		return Normalize(x.Target)
	}
	return ""
}

// addresses returns every address in a record, HTTPS and SVCB hints included:
// browsers connect to those too.
func addresses(rr dns.RR) (ips []net.IP) {
	var hints []dns.SVCBKeyValue
	switch x := rr.(type) {
	case *dns.A:
		return []net.IP{x.A}
	case *dns.AAAA:
		return []net.IP{x.AAAA}
	case *dns.HTTPS:
		hints = x.Value
	case *dns.SVCB:
		hints = x.Value
	}
	for _, h := range hints {
		switch x := h.(type) {
		case *dns.SVCBIPv4Hint:
			ips = append(ips, x.Hint...)
		case *dns.SVCBIPv6Hint:
			ips = append(ips, x.Hint...)
		}
	}
	return ips
}

// pointsHome: 0.0.0.0 and :: are how filters say "blocked", so they pass.
func pointsHome(m *dns.Msg) bool {
	for _, rr := range m.Answer {
		if slices.ContainsFunc(addresses(rr), atHome) {
			return true
		}
	}
	return false
}

func atHome(ip net.IP) bool {
	if ip == nil || ip.IsUnspecified() {
		return false
	}
	if v4 := inner4(ip); v4 != nil && !ip.Equal(v4) {
		ip = v4
	}
	v4 := ip.To4()
	return Internal(ip) || ip.IsLoopback() || ip.IsLinkLocalUnicast() || v4 != nil && v4[0] == 0
}

// inner4 is the IPv4 address carried inside a NAT64 (64:ff9b::/96) or 6to4
// (2002::/16) address, nil for any other.
func inner4(ip net.IP) net.IP {
	b := ip.To16()
	switch {
	case b == nil || ip.To4() != nil:
		return nil
	case b[0] == 0x20 && b[1] == 0x02:
		return net.IPv4(b[2], b[3], b[4], b[5])
	case bytes.Equal(b[:12], []byte{0, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0}):
		return net.IPv4(b[12], b[13], b[14], b[15])
	}
	return nil
}

func (e *Engine) ask(m *dns.Msg) (*dns.Msg, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	return e.Up(ctx, m)
}

func (e *Engine) block(r *dns.Msg, q dns.Question) *dns.Msg {
	e.Blocked.Add(1)
	switch q.Qtype {
	case dns.TypeA:
		r.Answer = []dns.RR{&dns.A{Hdr: hdr(q.Name, dns.TypeA, 60), A: net.IPv4zero}}
	case dns.TypeAAAA:
		r.Answer = []dns.RR{&dns.AAAA{Hdr: hdr(q.Name, dns.TypeAAAA, 60), AAAA: net.IPv6zero}}
	}
	return r
}

func hdr(n string, t uint16, ttl uint32) dns.RR_Header {
	return dns.RR_Header{Name: n, Rrtype: t, Class: dns.ClassINET, Ttl: ttl}
}

// Listen binds UDP and TCP on every address, or none of them.
func (e *Engine) Listen(addrs ...string) (stop func(), err error) {
	var srv []*dns.Server
	stop = func() {
		for _, s := range srv {
			_ = s.Shutdown()
		}
	}
	for _, a := range addrs {
		pc, err := net.ListenPacket("udp", a)
		if err != nil {
			stop()
			return nil, err
		}
		ln, err := net.Listen("tcp", a)
		if err != nil {
			pc.Close()
			stop()
			return nil, err
		}
		for _, s := range []*dns.Server{{PacketConn: pc, Handler: e}, {Listener: ln, Handler: e}} {
			ready := make(chan struct{})
			s.NotifyStartedFunc = func() { close(ready) }
			srv = append(srv, s)
			go func() { _ = s.ActivateAndServe() }()
			<-ready
		}
	}
	return stop, nil
}

func (e *Engine) paths() (string, string) {
	return filepath.Join(e.Dir, "adulto.bin"), filepath.Join(e.Dir, "contorno.bin")
}

// Load brings back the last good lists from disk.
func (e *Engine) Load() error {
	pa, pb := e.paths()
	a, err1 := LoadSet(pa)
	b, err2 := LoadSet(pb)
	e.lists.Store(&lists{a, b})
	return errors.Join(err1, err2)
}

func (e *Engine) Counts() (adult, bypass int) {
	l := e.lists.Load()
	return len(l.adult), len(l.bypass)
}

// Update downloads the lists. A source that fails never shrinks what is
// already blocked: the old entries stay until every source answers.
func (e *Engine) Update(ctx context.Context) error {
	old := e.lists.Load()
	a, err1 := e.fetch(ctx, AdultLists, old.adult)
	b, err2 := e.fetch(ctx, BypassLists, old.bypass)
	e.lists.Store(&lists{a, b})
	pa, pb := e.paths()
	return errors.Join(err1, err2, SaveSet(pa, a), SaveSet(pb, b))
}

func (e *Engine) fetch(ctx context.Context, urls []string, old Set) (Set, error) {
	c := &http.Client{Timeout: 3 * time.Minute, Transport: &http.Transport{
		Proxy: http.ProxyFromEnvironment, DialContext: e.dial, ForceAttemptHTTP2: true}}
	var (
		mu   sync.Mutex
		wg   sync.WaitGroup
		all  []uint64
		errs []error
	)
	for _, u := range urls {
		wg.Add(1)
		go func() {
			defer wg.Done()
			h, err := getList(ctx, c, u)
			for from, to := range reserves {
				if name, ok := strings.CutPrefix(u, from); ok && err != nil {
					h, err = getList(ctx, c, to+name)
				}
			}
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", u, err))
				return
			}
			e.Logf("lista %s: %d dominios", u, len(h))
			all = append(all, h...)
		}()
	}
	wg.Wait()
	if len(errs) > 0 {
		all = append(all, old...)
	}
	return MakeSet(all), errors.Join(errs...)
}

func getList(ctx context.Context, c *http.Client, u string) ([]uint64, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "lumen-windows")
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	h, err := ParseList(resp.Body)
	// Small is fine, a list may shrink on purpose. Empty is not a list.
	if err == nil && len(h) == 0 {
		err = errors.New("veio vazia")
	}
	return h, err
}

// dial resolves through our own upstream, so updates work before Windows
// points at us and while port 53 is closed to everyone else.
func (e *Engine) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	d := net.Dialer{Timeout: 10 * time.Second}
	host, port, err := net.SplitHostPort(addr)
	if err != nil || net.ParseIP(host) != nil || host == "localhost" {
		return d.DialContext(ctx, network, addr)
	}
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(host), dns.TypeA)
	r, err := e.ask(m)
	if err != nil {
		return nil, err
	}
	err = fmt.Errorf("sem endereco para %s", host)
	for _, rr := range r.Answer {
		if a, ok := rr.(*dns.A); ok && !a.A.IsUnspecified() {
			var c net.Conn
			if c, err = d.DialContext(ctx, network, net.JoinHostPort(a.A.String(), port)); err == nil {
				return c, nil
			}
		}
	}
	return nil, err
}
