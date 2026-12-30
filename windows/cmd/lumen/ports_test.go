package main

import (
	"encoding/binary"
	"net"
	"slices"
	"testing"
)

func TestParseUDPOwners(t *testing.T) {
	type r struct {
		ip   string
		port uint16
		pid  uint32
	}
	table := func(v6 bool, rows ...r) []byte {
		b := binary.LittleEndian.AppendUint32(nil, uint32(len(rows)))
		for _, x := range rows {
			if v6 {
				b = append(append(b, net.ParseIP(x.ip).To16()...), 0, 0, 0, 0)
			} else {
				b = append(b, net.ParseIP(x.ip).To4()...)
			}
			b = append(binary.BigEndian.AppendUint16(b, x.port), 0, 0)
			b = binary.LittleEndian.AppendUint32(b, x.pid)
		}
		return append(b, make([]byte, 100)...) // the buffer is bigger than the table
	}
	v4 := net.ParseIP("127.0.0.1")
	for name, c := range map[string]struct {
		b    []byte
		v6   bool
		ip   net.IP
		want []uint32
	}{
		"ours":          {table(false, r{"0.0.0.0", 53, 9}, r{"127.0.0.1", 53, 7}, r{"127.0.0.1", 54, 8}), false, v4, []uint32{7}},
		"only wildcard": {table(false, r{"0.0.0.0", 53, 9}), false, v4, []uint32{9}},
		"two":           {table(false, r{"127.0.0.1", 53, 7}, r{"127.0.0.1", 53, 9}), false, v4, []uint32{7, 9}},
		"nobody":        {table(false), false, v4, nil},
		"v6":            {table(true, r{"::", 53, 9}, r{"::1", 53, 7}), true, net.IPv6loopback, []uint32{7}},
		"cut short":     {[]byte{9, 0, 0, 0, 1}, false, v4, nil},
	} {
		if got := parseUDPOwners(c.b, c.v6, c.ip, 53); !slices.Equal(got, c.want) {
			t.Error(name, got)
		}
	}
}
