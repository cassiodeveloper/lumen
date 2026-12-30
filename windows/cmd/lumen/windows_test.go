//go:build windows

package main

import (
	"bytes"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"lumen.local/agent/core"
)

func freshState(t *testing.T) *State {
	if err := os.MkdirAll(home(), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(statePath())
	st, err := loadState()
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func TestBrowsersLockAndRestore(t *testing.T) {
	const chrome = `SOFTWARE\Policies\Google\Chrome`
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, chrome, registry.ALL_ACCESS)
	if err != nil {
		t.Fatal(err)
	}
	defer k.Close()
	_ = k.SetStringValue("DnsOverHttpsMode", "secure")
	_ = k.SetStringValue("HomepageLocation", "x")
	st := freshState(t)
	if ch, err := lockBrowsers(st); err != nil || !ch {
		t.Fatal(ch, err)
	}
	if v, _, _ := k.GetStringValue("DnsOverHttpsMode"); v != "off" {
		t.Fatal(v)
	}
	if ch, err := lockBrowsers(st); err != nil || ch {
		t.Fatal("second pass must be a no-op", ch, err)
	}
	st, _ = loadState() // what uninstall reads
	if err := unlockBrowsers(st); err != nil {
		t.Fatal(err)
	}
	if v, _, _ := k.GetStringValue("DnsOverHttpsMode"); v != "secure" {
		t.Fatal("old value lost: " + v)
	}
	if v, _, _ := k.GetStringValue("HomepageLocation"); v != "x" {
		t.Fatal("someone else's policy lost")
	}
	if _, _, err := k.GetIntegerValue("BuiltInDnsClientEnabled"); err == nil {
		t.Fatal("our value left behind")
	}
	if e, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Policies\Vivaldi`, registry.QUERY_VALUE); err == nil {
		e.Close()
		t.Fatal("empty key left behind")
	}
}

func TestAdapters(t *testing.T) {
	as, err := adapters()
	if err != nil || len(as) == 0 {
		t.Fatal(as, err)
	}
	t.Logf("%+v", as)
}

func TestListenLocalMovesOver(t *testing.T) {
	e := core.New(t.TempDir())
	stop, ip, err := listenLocal(e)
	if err != nil {
		t.Skip(err)
	}
	defer stop()
	if ip != "127.0.0.1" {
		t.Log("port 53 busy, got", ip)
	}
	stop2, ip2, err := listenLocal(e)
	if err != nil || ip2 == ip || !net.ParseIP(ip2).IsLoopback() {
		t.Fatal(ip2, err)
	}
	stop2()
}

// A user who opens the file the moment it appears must never read the key.
func TestStateIsBornLocked(t *testing.T) {
	p := filepath.Join(t.TempDir(), "x")
	name, _ := windows.UTF16PtrFromString(p)
	stop, done := make(chan struct{}), make(chan bool)
	go func() {
		got := false
		buf := make([]byte, 64)
		for {
			select {
			case <-stop:
				done <- got
				return
			default:
			}
			h, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, 0, 0)
			if err != nil {
				continue
			}
			var n uint32
			if windows.ReadFile(h, buf, &n, nil) == nil && n == 0 {
				got = true // opened before the content: the old mistake
			}
			windows.CloseHandle(h)
		}
	}()
	for range 300 {
		if err := writePrivate(p, []byte("secret")); err != nil && !errors.Is(err, windows.ERROR_SHARING_VIOLATION) && !errors.Is(err, windows.ERROR_FILE_EXISTS) && !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			t.Fatal(err)
		}
	}
	close(stop)
	if <-done {
		t.Fatal("opened before the content was in")
	}
	_ = os.Remove(p)
	if err := writePrivate(p, []byte("secret")); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(p); err != nil || string(b) != "secret" {
		t.Fatal(string(b), err)
	}
	sd, err := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	if s := sd.String(); !strings.Contains(s, ";SY)") || strings.Contains(s, ";WD)") || strings.Contains(s, ";BU)") {
		t.Fatal(s)
	}
}

func TestPortOwner(t *testing.T) {
	c, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	port := uint16(c.LocalAddr().(*net.UDPAddr).Port)
	own, err := udpOwners(net.IPv4(127, 0, 0, 1), port)
	if err != nil || len(own) != 1 || own[0] != uint32(os.Getpid()) {
		t.Fatal(own, os.Getpid(), err)
	}
	if own, err = udpOwners(net.IPv4(127, 0, 0, 2), port); err != nil || len(own) != 0 {
		t.Fatal(own, err)
	}
}

func TestIPv6PortTaken(t *testing.T) {
	e := core.New(t.TempDir())
	thief, err := net.ListenPacket("udp", "[::1]:5399")
	if err != nil {
		t.Skip(err)
	}
	l := &local6{listen: func() (func(), error) { return e.Listen("[::1]:5399") }}
	if a := l.addr(); a != nowhere6 {
		t.Fatal(a)
	}
	thief.Close()
	if a := l.addr(); a != "::1" {
		t.Fatal(a, l.err)
	}
	if a := l.addr(); a != "::1" {
		t.Fatal("must stay", a)
	}
	l.close()
	if a := l.addr(); a != nowhere6 {
		t.Fatal("closed for good", a)
	}
}

func TestCopySelfWhileHeld(t *testing.T) {
	var err error
	if self, err = holdSelf(); err != nil {
		t.Fatal(err)
	}
	defer self.Close()
	to := filepath.Join(t.TempDir(), "copy.exe")
	if err := copySelf(to); err != nil {
		t.Fatal(err)
	}
	me, _ := os.Executable()
	a, _ := os.ReadFile(me)
	b, _ := os.ReadFile(to)
	if len(a) == 0 || !bytes.Equal(a, b) {
		t.Fatal(len(a), len(b))
	}
	if err := os.Rename(me, me+".x"); err == nil {
		_ = os.Rename(me+".x", me)
		t.Fatal("somebody could swap the installer")
	}
}
