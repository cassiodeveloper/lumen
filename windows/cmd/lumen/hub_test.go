package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"lumen.local/agent/core"
)

func TestExceptIP(t *testing.T) {
	if g := exceptIPs("192.168.1.50", "10.0.0.2", "10.0.0.1", "10.0.0.1"); g != "1.0.0.0-10.0.0.0,10.0.0.3-192.168.1.49,192.168.1.51-255.255.255.255" {
		t.Fatal(g)
	}
	if g := exceptIPs("192.168.1.50"); g != "1.0.0.0-192.168.1.49,192.168.1.51-255.255.255.255" {
		t.Fatal(g)
	}
	for _, bad := range []string{"", "lumen", "::1"} {
		if exceptIPs(bad) != "1.0.0.0-255.255.255.255" {
			t.Fatal("must close everything: " + bad)
		}
	}
}

func TestIsLumen(t *testing.T) {
	body := `{"version":"0.1.12","authed":false,"lockout":0}`
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(body)) }))
	defer s.Close()
	h := strings.TrimPrefix(s.URL, "http://")
	if !isLumen(h) {
		t.Fatal("real panel refused")
	}
	if body = `{"ok":true}`; isLumen(h) {
		t.Fatal("other device accepted")
	}
}

func TestLocateOnlyAtHome(t *testing.T) {
	key, _ := core.KeyFromCode("ABCD-EFGH-JKLM")
	h := &Hub{IP: "192.168.1.9", Key: key, Net: "aa:aa"}
	no := errors.New("silence")
	asked := []string{}
	probe := func(good ...string) func(string) (bool, error) {
		return func(ip string) (bool, error) {
			asked = append(asked, ip)
			for _, g := range good {
				if g == ip {
					return true, nil
				}
			}
			return false, no
		}
	}
	find := func(ip string, err error) func() (string, error) {
		return func() (string, error) { asked = append(asked, "mdns"); return ip, err }
	}
	for _, c := range []struct {
		name  string
		h     *Hub
		gws   []string
		good  string
		found string
		want  string
		asks  string
	}{
		{"home", h, []string{"bb:bb", "aa:aa"}, "192.168.1.9", "", "192.168.1.9", "192.168.1.9"},
		{"other network: total silence", h, []string{"cc:cc"}, "192.168.1.9", "192.168.1.9", "", ""},
		{"no router seen", h, nil, "192.168.1.9", "192.168.1.9", "", ""},
		{"new address", h, []string{"aa:aa"}, "192.168.1.20", "192.168.1.20", "192.168.1.20", "192.168.1.9 mdns 192.168.1.20"},
		{"impostor at home", h, []string{"aa:aa"}, "", "192.168.1.66", "", "192.168.1.9 mdns 192.168.1.66"},
		{"never linked", &Hub{IP: "192.168.1.9", Net: "aa:aa"}, []string{"aa:aa"}, "192.168.1.9", "", "", ""},
		{"network never saved", &Hub{IP: "192.168.1.9", Key: key}, []string{""}, "192.168.1.9", "", "", ""},
		{"no hub", nil, []string{"aa:aa"}, "", "", "", ""},
	} {
		asked = nil
		if ip, cat := locate(c.h, c.gws, probe(c.good), find(c.found, nil)); ip != c.want || cat != (c.want != "") || strings.Join(asked, " ") != c.asks {
			t.Errorf("%s: %q %v, asked %v", c.name, ip, cat, asked)
		}
	}
}

func TestStateKeepsTheKey(t *testing.T) {
	key, _ := core.KeyFromCode("ABCD-EFGH-JKLM")
	b, err := json.Marshal(&Hub{IP: "1.2.3.4", Key: key, Net: "aa"})
	var h Hub
	if err != nil || json.Unmarshal(b, &h) != nil || h.Key != key || h.Net != "aa" {
		t.Fatal(string(b), err)
	}
	for _, old := range []string{`{"ip":"1.2.3.4","mac":"xx"}`, `{"ip":"1.2.3.4","key":""}`, `{"ip":"1.2.3.4","key":"rubbish"}`} {
		h = Hub{}
		if err := json.Unmarshal([]byte(old), &h); err != nil || h.Key.Valid() || h.IP != "1.2.3.4" {
			t.Fatal(old, h, err)
		}
	}
}
