// SPDX-License-Identifier: GPL-3.0-or-later

// Package core is the portable half of the LUMEN agent: lists, policy and the
// local DNS server. Same rules as the hub firmware (lumen_core.c).
package core

import (
	"bufio"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

func Hash(s string) uint64 {
	h := uint64(0xcbf29ce484222325)
	for i := 0; i < len(s); i++ {
		h ^= uint64(s[i])
		h *= 0x100000001b3
	}
	h ^= h >> 30
	h *= 0xbf58476d1ce4e5b9
	h ^= h >> 27
	h *= 0x94d049bb133111eb
	h ^= h >> 31
	return h
}

// Set is a sorted, deduplicated list of domain hashes.
type Set []uint64

func (s Set) has(name string) bool {
	_, ok := slices.BinarySearch(s, Hash(name))
	return ok
}

// Match reports whether name or any parent domain is in the set.
func (s Set) Match(name string) bool {
	for len(s) > 0 && name != "" {
		if s.has(name) {
			return true
		}
		i := strings.IndexByte(name, '.')
		if i < 0 {
			break
		}
		name = name[i+1:]
	}
	return false
}

func Normalize(s string) string {
	s = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "."))
	if s == "" || len(s) > 253 || strings.Contains(s, "..") || s[0] == '.' {
		return ""
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_') {
			return ""
		}
	}
	return s
}

// ParseLine reads one line of a hosts, wildcard, plain or ||adblock^ list.
func ParseLine(l string) string {
	if t := strings.TrimSpace(l); t == "" || t[0] == '!' || t[0] == '[' {
		return ""
	}
	if i := strings.IndexByte(l, '#'); i >= 0 {
		l = l[:i]
	}
	f := strings.Fields(l)
	if len(f) == 0 {
		return ""
	}
	d := f[0]
	if len(f) > 1 {
		if strings.Trim(d, "0123456789abcdef.:") != "" {
			return ""
		}
		d = f[1]
	}
	if strings.HasPrefix(d, "||") {
		if !strings.HasSuffix(d, "^") {
			return ""
		}
		d = d[2 : len(d)-1]
	}
	d = Normalize(strings.TrimPrefix(d, "*."))
	switch d {
	case "localhost", "localhost.localdomain", "local", "broadcasthost", "ip6-localhost", "ip6-loopback":
		return ""
	}
	if !strings.ContainsAny(d, "abcdefghijklmnopqrstuvwxyz") {
		return ""
	}
	return d
}

func ParseList(r io.Reader) ([]uint64, error) {
	var out []uint64
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		if d := ParseLine(sc.Text()); d != "" {
			out = append(out, Hash(d))
		}
	}
	return out, sc.Err()
}

func MakeSet(h []uint64) Set {
	slices.Sort(h)
	return slices.Clip(slices.Compact(h))
}

var errCorrupt = errors.New("lista salva corrompida")

// SaveSet writes atomically, with a checksum, so a power cut never leaves half a list.
func SaveSet(path string, s Set) error {
	b := make([]byte, 0, len(s)*8+4)
	for _, h := range s {
		b = binary.LittleEndian.AppendUint64(b, h)
	}
	b = binary.LittleEndian.AppendUint32(b, crc32.ChecksumIEEE(b))
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(path+".tmp", b, 0o644); err != nil {
		return err
	}
	return os.Rename(path+".tmp", path)
}

func LoadSet(path string) (Set, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(b) < 4 || (len(b)-4)%8 != 0 {
		return nil, errCorrupt
	}
	n := len(b) - 4
	if crc32.ChecksumIEEE(b[:n]) != binary.LittleEndian.Uint32(b[n:]) {
		return nil, errCorrupt
	}
	s := make(Set, n/8)
	for i := range s {
		s[i] = binary.LittleEndian.Uint64(b[i*8:])
	}
	return s, nil
}
