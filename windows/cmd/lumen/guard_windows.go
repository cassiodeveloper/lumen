// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"errors"
	"fmt"
	"net"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"lumen.local/agent/core"
)

const ruleName = "LUMEN DNS"

func system32(exe string) string {
	d, err := windows.GetSystemDirectory()
	if err != nil {
		d = `C:\Windows\System32`
	}
	return filepath.Join(d, exe)
}

func netsh(args ...string) error {
	c := exec.Command(system32("netsh.exe"), args...)
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := c.CombinedOutput()
	if err != nil {
		return fmt.Errorf("netsh %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// ---- network adapters ----

type adapter struct {
	guid   string
	v4, v6 uint32
	dns4   []string
	dns6   []string
	vpn    bool
	suffix []string
	gw4    []string // routers
	nets   []*net.IPNet
}

// has reports whether ip is on the network this adapter is connected to.
func (a adapter) has(ip string) bool {
	x := net.ParseIP(ip)
	return slices.ContainsFunc(a.nets, func(n *net.IPNet) bool { return n.Contains(x) })
}

func adapters() ([]adapter, error) {
	const flags = windows.GAA_FLAG_SKIP_ANYCAST | windows.GAA_FLAG_SKIP_MULTICAST | windows.GAA_FLAG_SKIP_FRIENDLY_NAME | windows.GAA_FLAG_INCLUDE_GATEWAYS
	size := uint32(32 << 10)
	for range 4 {
		buf := make([]byte, size)
		p := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, flags, 0, p, &size)
		if errors.Is(err, windows.ERROR_BUFFER_OVERFLOW) {
			continue
		}
		if err != nil {
			return nil, err
		}
		var out []adapter
		for ; p != nil; p = p.Next {
			if p.IfType == windows.IF_TYPE_SOFTWARE_LOOPBACK || p.OperStatus != windows.IfOperStatusUp {
				continue
			}
			a := adapter{guid: windows.BytePtrToString(p.AdapterName), v4: p.IfIndex, v6: p.Ipv6IfIndex}
			a.vpn = isVPN(p.IfType, windows.UTF16PtrToString(p.Description))
			if a.vpn {
				a.suffix = append(a.suffix, windows.UTF16PtrToString(p.DnsSuffix))
				for s := p.FirstDnsSuffix; s != nil; s = s.Next {
					a.suffix = append(a.suffix, windows.UTF16ToString(s.String[:]))
				}
			}
			for d := p.FirstDnsServerAddress; d != nil; d = d.Next {
				ip := d.Address.IP()
				switch {
				case ip == nil:
				case ip.To4() != nil:
					a.dns4 = append(a.dns4, ip.String())
				default:
					a.dns6 = append(a.dns6, ip.String())
				}
			}
			for u := p.FirstUnicastAddress; u != nil; u = u.Next {
				if ip := u.Address.IP().To4(); ip != nil {
					m := net.CIDRMask(int(u.OnLinkPrefixLength), 32)
					a.nets = append(a.nets, &net.IPNet{IP: ip.Mask(m), Mask: m})
				}
			}
			for g := p.FirstGatewayAddress; g != nil; g = g.Next {
				if ip := g.Address.IP().To4(); ip != nil {
					a.gw4 = append(a.gw4, ip.String())
				}
			}
			out = append(out, a)
		}
		return out, nil
	}
	return nil, errors.New("lista de adaptadores nao estabilizou")
}

func dnsKey(guid string, v6 bool) string {
	fam := "Tcpip"
	if v6 {
		fam = "Tcpip6"
	}
	return `SYSTEM\CurrentControlSet\Services\` + fam + `\Parameters\Interfaces\` + guid
}

// manualDNS returns the DNS typed by hand on an adapter, "" when automatic.
func manualDNS(guid string, v6 bool) string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, dnsKey(guid, v6), registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer k.Close()
	s, _, _ := k.GetStringValue("NameServer")
	return s
}

// automaticDNS returns the DNS the network handed out, kept by Windows even
// while the adapter points at us.
func automaticDNS(guid string) []string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, dnsKey(guid, false), registry.QUERY_VALUE)
	if err != nil {
		return nil
	}
	defer k.Close()
	s, _, _ := k.GetStringValue("DhcpNameServer")
	return splitIPs(s)
}

func splitIPs(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' })
}

// learnVPN reads the company DNS off the VPN adapters. It must run before
// pinDNS, which hides that address.
func learnVPN(st *State, as []adapter) core.VPN {
	var v core.VPN
	for _, a := range as {
		if !a.vpn {
			continue
		}
		var now []string
		for _, ip := range a.dns4 {
			if !net.ParseIP(ip).IsLoopback() {
				now = append(now, ip)
			}
		}
		if len(now) == 0 {
			now = automaticDNS(a.guid)
		}
		if len(now) == 0 {
			now = st.VPNDNS[a.guid]
		} else if !slices.Equal(now, st.VPNDNS[a.guid]) {
			st.VPNDNS[a.guid] = now
			_ = st.save() // only a shortcut for the next start
		}
		v.Servers = append(v.Servers, now...)
		v.Suffixes = append(v.Suffixes, a.suffix...)
	}
	return v
}

// isOurs reports whether a DNS address is one this program puts on adapters.
func isOurs(ip string) bool {
	return ip == nowhere4 || ip == nowhere6 || net.ParseIP(ip).IsLoopback()
}

func only(have []string, want string) bool { return len(have) == 1 && have[0] == want }

// pinDNS points every adapter in use at the local filter. It remembers what was
// there before, once, so uninstalling puts it back.
func pinDNS(st *State, as []adapter, v4, v6 string) (changed bool, err error) {
	var errs []error
	pin := func(a adapter, fam string, idx uint32, have []string, want string) {
		if idx == 0 || want == "" || only(have, want) {
			return
		}
		key := fam + a.guid
		if _, seen := st.OldDNS[key]; !seen {
			old := manualDNS(a.guid, fam == "ipv6")
			if isOurs(old) || a.vpn { // ours, left behind; a VPN sets its own DNS on every connection
				old = ""
			}
			st.OldDNS[key] = old
			// Saved before touching the adapter: a crash must not lose the way back.
			if e := st.save(); e != nil {
				errs = append(errs, e)
				return
			}
		}
		if a.vpn && !slices.ContainsFunc(have, isOurs) {
			// Some VPN clients put their DNS back at once. Three tries, then the
			// firewall rule alone holds, instead of dropping the VPN forever.
			if st.tries[key] >= 3 {
				return
			}
			st.tries[key]++
		}
		if e := setDNS(fam, idx, []string{want}); e != nil {
			errs = append(errs, e)
			return
		}
		changed = true
	}
	for key := range st.tries { // a new connection starts counting again
		if !slices.ContainsFunc(as, func(a adapter) bool { return a.guid == key[4:] }) {
			delete(st.tries, key)
		}
	}
	for _, a := range as {
		pin(a, "ipv4", a.v4, a.dns4, v4)
		if len(a.dns6) > 0 {
			pin(a, "ipv6", a.v6, a.dns6, v6)
		}
	}
	return changed, errors.Join(errs...)
}

func setDNS(fam string, idx uint32, ips []string) error {
	name := "name=" + strconv.Itoa(int(idx))
	if len(ips) == 0 {
		return netsh("interface", fam, "set", "dnsservers", name, "source=dhcp")
	}
	if err := netsh("interface", fam, "set", "dnsservers", name, "source=static", "address="+ips[0], "validate=no"); err != nil {
		return err
	}
	for i, ip := range ips[1:] {
		if err := netsh("interface", fam, "add", "dnsservers", name, "address="+ip, "index="+strconv.Itoa(i+2), "validate=no"); err != nil {
			return err
		}
	}
	return nil
}

// unpinDNS restores every adapter, including ones unplugged right now.
func unpinDNS(st *State) error {
	up := map[string]adapter{}
	if as, err := adapters(); err == nil {
		for _, a := range as {
			up[a.guid] = a
		}
	}
	var errs []error
	for key, old := range st.OldDNS {
		fam, guid := key[:4], key[4:]
		ips := splitIPs(old)
		if a, ok := up[guid]; ok {
			if a.vpn && fam == "ipv4" {
				ips = st.VPNDNS[guid] // keeps a connected VPN working
			}
			idx := a.v4
			if fam == "ipv6" {
				idx = a.v6
			}
			errs = append(errs, setDNS(fam, idx, ips))
			continue
		}
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, dnsKey(guid, fam == "ipv6"), registry.SET_VALUE)
		if err != nil {
			continue // adapter is gone for good
		}
		errs = append(errs, k.SetStringValue("NameServer", old))
		k.Close()
	}
	return errors.Join(errs...)
}

// ---- firewall ----

type rule struct {
	name, proto, port, ip string
	resolver              bool // only Windows' own DNS client
}

func rules(open ...string) []rule {
	const v6 = "2000::/3,fc00::/7,fe80::/10,100::/64"
	var out []rule
	for _, p := range []string{"UDP", "TCP"} {
		out = append(out,
			rule{name: ruleName + " 53 " + p, proto: p, port: "53", ip: exceptIPs(open...)},
			rule{name: ruleName + " 53 v6 " + p, proto: p, port: "53", ip: v6},
			// Windows itself may only ask us, even when a VPN client keeps
			// putting its own DNS back on the adapter.
			rule{name: ruleName + " 53 Windows " + p, proto: p, port: "53", ip: exceptIPs(), resolver: true},
			rule{name: ruleName + " 853 " + p, proto: p, port: "853", ip: "any"},
			rule{name: ruleName + " DoH " + p, proto: p, port: dohPorts, ip: strings.Join(dohV4, ",")},
			rule{name: ruleName + " DoH v6 " + p, proto: p, port: dohPorts, ip: strings.Join(dohV6, ",")})
	}
	return out
}

func closePorts(open ...string) error {
	var errs []error
	for _, r := range rules(open...) {
		_ = netsh("advfirewall", "firewall", "delete", "rule", "name="+r.name)
		args := []string{"advfirewall", "firewall", "add", "rule", "name=" + r.name, "dir=out", "action=block",
			"profile=any", "protocol=" + r.proto, "remoteport=" + r.port, "remoteip=" + r.ip}
		if r.resolver {
			args = append(args, "program="+system32("svchost.exe"), "service=dnscache")
		}
		errs = append(errs, netsh(args...))
	}
	return errors.Join(errs...)
}

func openPorts() {
	for _, r := range rules() {
		_ = netsh("advfirewall", "firewall", "delete", "rule", "name="+r.name)
	}
}

// portsClosed reports whether every rule still exists and is switched on.
func portsClosed() bool {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE,
		`SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules`, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()
	names, err := k.ReadValueNames(-1)
	if err != nil {
		return false
	}
	on := map[string]bool{}
	for _, n := range names {
		v, _, err := k.GetStringValue(n)
		if err != nil || !strings.Contains(v, "Name="+ruleName) {
			continue
		}
		for _, f := range strings.Split(v, "|") {
			if nm, ok := strings.CutPrefix(f, "Name="); ok && strings.Contains(v, "Active=TRUE") && strings.Contains(v, "Action=Block") {
				on[nm] = true
			}
		}
	}
	for _, r := range rules() {
		if !on[r.name] {
			return false
		}
	}
	return true
}

// ---- browsers ----

type policy struct {
	key, name string
	str       string // used when not empty
	num       uint32
}

func policies() []policy {
	var out []policy
	for _, k := range []string{`Google\Chrome`, `Microsoft\Edge`, `BraveSoftware\Brave`, `Vivaldi`, `Chromium`} {
		k = `SOFTWARE\Policies\` + k
		out = append(out, policy{key: k, name: "DnsOverHttpsMode", str: "off"}, policy{key: k, name: "BuiltInDnsClientEnabled"})
	}
	const ff = `SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS`
	return append(out, policy{key: `SOFTWARE\Policies\BraveSoftware\Brave`, name: "TorDisabled", num: 1},
		policy{key: ff, name: "Enabled"}, policy{key: ff, name: "Locked", num: 1})
}

// lockBrowsers turns off the browsers' own encrypted DNS. Returns whether anything had to change.
func lockBrowsers(st *State) (bool, error) {
	var errs []error
	changed := false
	for _, p := range policies() {
		k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, p.key, registry.QUERY_VALUE|registry.SET_VALUE)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		var old string
		var same bool
		if p.str != "" {
			s, _, err := k.GetStringValue(p.name)
			if err == nil {
				old, same = "s"+s, s == p.str
			}
		} else {
			n, _, err := k.GetIntegerValue(p.name)
			if err == nil {
				old, same = "n"+strconv.FormatUint(n, 10), n == uint64(p.num)
			}
		}
		id := p.key + `\` + p.name
		if _, seen := st.OldPolicy[id]; !seen {
			st.OldPolicy[id] = old
			if err := st.save(); err != nil {
				errs = append(errs, err)
				k.Close()
				continue
			}
		}
		if !same {
			changed = true
			if p.str != "" {
				errs = append(errs, k.SetStringValue(p.name, p.str))
			} else {
				errs = append(errs, k.SetDWordValue(p.name, p.num))
			}
		}
		k.Close()
	}
	return changed, errors.Join(errs...)
}

func unlockBrowsers(st *State) error {
	var errs []error
	for _, p := range policies() {
		old, seen := st.OldPolicy[p.key+`\`+p.name]
		if !seen {
			continue
		}
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, p.key, registry.SET_VALUE)
		if err != nil {
			continue
		}
		switch {
		case strings.HasPrefix(old, "s"):
			err = k.SetStringValue(p.name, old[1:])
		case strings.HasPrefix(old, "n"):
			n, _ := strconv.ParseUint(old[1:], 10, 32)
			err = k.SetDWordValue(p.name, uint32(n))
		default:
			if err = k.DeleteValue(p.name); errors.Is(err, registry.ErrNotExist) {
				err = nil
			}
		}
		errs = append(errs, err)
		k.Close()
		dropIfEmpty(p.key)
	}
	return errors.Join(errs...)
}

// dropIfEmpty removes a policy key we may have created. DeleteKey would take
// other people's values along, so it has to be checked first.
func dropIfEmpty(path string) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE)
	if err != nil {
		return
	}
	i, err := k.Stat()
	k.Close()
	if err == nil && i.ValueCount == 0 && i.SubKeyCount == 0 {
		_ = registry.DeleteKey(registry.LOCAL_MACHINE, path)
	}
}

var getUDPTable = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetExtendedUdpTable")

// udpOwners lists the processes that may receive what is sent to ip:port. Whoever
// listens on the exact address comes first, so all-addresses only counts alone.
func udpOwners(ip net.IP, port uint16) ([]uint32, error) {
	family, v6 := uintptr(windows.AF_INET), ip.To4() == nil
	if v6 {
		family = windows.AF_INET6
	}
	const ownerPID = 1 // UDP_TABLE_OWNER_PID
	size := uint32(16 << 10)
	for range 6 {
		buf := make([]byte, size)
		r, _, _ := getUDPTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, family, ownerPID, 0)
		if syscall.Errno(r) == windows.ERROR_INSUFFICIENT_BUFFER {
			size += 4 << 10 // may grow again before the next call
			continue
		}
		if r != 0 {
			return nil, syscall.Errno(r)
		}
		return parseUDPOwners(buf, v6, ip, port), nil
	}
	return nil, errors.New("lista de portas nao estabilizou")
}

func flushDNS() {
	_, _, _ = windows.NewLazySystemDLL("dnsapi.dll").NewProc("DnsFlushResolverCache").Call()
}

// ---- hub identity ----

var sendARP = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("SendARP")

func macOf(ip string) string {
	v4 := net.ParseIP(ip).To4()
	if v4 == nil {
		return ""
	}
	var mac [8]byte
	n := uint32(len(mac))
	dst := *(*uint32)(unsafe.Pointer(&v4[0]))
	r, _, _ := sendARP.Call(uintptr(dst), 0, uintptr(unsafe.Pointer(&mac[0])), uintptr(unsafe.Pointer(&n)))
	if r != 0 || n != 6 {
		return ""
	}
	return net.HardwareAddr(mac[:6]).String()
}

// routers returns the MAC of the router of every network this computer is on.
// VPNs do not count: they come along to any network.
func routers(as []adapter) (macs []string) {
	for _, a := range as {
		if a.vpn {
			continue
		}
		for _, g := range a.gw4 {
			if m := macOf(g); m != "" && !slices.Contains(macs, m) {
				macs = append(macs, m)
			}
		}
	}
	return macs
}

// ---- help page ----

// showHelp opens the page in the session of whoever is at the keyboard: a
// service has no screen of its own.
func showHelp(page string) error {
	s := windows.WTSGetActiveConsoleSessionId()
	if s == 0xFFFFFFFF {
		return errors.New("ninguem conectado")
	}
	var tok windows.Token
	if err := windows.WTSQueryUserToken(s, &tok); err != nil {
		return err
	}
	defer tok.Close()
	var env *uint16
	if err := windows.CreateEnvironmentBlock(&env, tok, false); err != nil {
		return err
	}
	defer windows.DestroyEnvironmentBlock(env)
	win, err := windows.GetWindowsDirectory()
	if err != nil {
		return err
	}
	cmd, err := windows.UTF16PtrFromString(windows.ComposeCommandLine([]string{filepath.Join(win, "explorer.exe"), page}))
	if err != nil {
		return err
	}
	// Without the desktop name the window would open on the service's hidden one.
	desk, _ := windows.UTF16PtrFromString(`winsta0\default`)
	si := windows.StartupInfo{Desktop: desk}
	si.Cb = uint32(unsafe.Sizeof(si))
	var pi windows.ProcessInformation
	if err := windows.CreateProcessAsUser(tok, nil, cmd, nil, nil, false, windows.CREATE_UNICODE_ENVIRONMENT, env, nil, &si, &pi); err != nil {
		return err
	}
	_ = windows.CloseHandle(pi.Thread)
	return windows.CloseHandle(pi.Process)
}
