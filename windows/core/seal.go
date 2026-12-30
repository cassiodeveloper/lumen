// SPDX-License-Identifier: GPL-3.0-or-later
package core

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

// Key ties this computer to one LUMEN. It is born from the code shown in the
// panel (pair.c in the firmware does the same) and never travels.
//
//	question  "LMN1" id[4] nonce[12] ciphertext tag[16]
//	answer    "LMN2" nonce[12] ciphertext tag[16]
//
// Only the LUMEN that made the code can read a question or answer it.
type Key struct {
	id       [4]byte
	ask, ans [32]byte
}

const (
	SealPort    = "5453"
	profileName = "_perfil.lumen.local."
	sealWait    = 2500 * time.Millisecond
)

// About is what this program tells the LUMEN of the house about itself, for the
// panel to show: "<version> <computer name>". It only travels sealed, to a
// LUMEN that already proved who it is by opening the question.
var About string

// aboutOption is a local use EDNS option (RFC 6891). LUMENs older than 0.1.13 ignore it.
const aboutOption = dns.EDNS0LOCALSTART

func (k Key) Valid() bool { return k != Key{} }

func fromRaw(b []byte) (k Key) {
	copy(k.id[:], b)
	copy(k.ask[:], b[4:])
	copy(k.ans[:], b[36:])
	return k
}

// KeyFromCode takes the code as people type it: any case, dashes or not.
func KeyFromCode(code string) (Key, error) {
	code = strings.Map(func(r rune) rune {
		if r == '-' || r == ' ' {
			return -1
		}
		return r
	}, strings.ToUpper(strings.TrimSpace(code)))
	if len(code) != 12 || strings.Trim(code, "ABCDEFGHJKLMNPQRSTUVWXYZ23456789") != "" {
		return Key{}, errors.New("o codigo tem 12 letras e numeros, sem 0, O, 1 ou I")
	}
	b, err := pbkdf2.Key(sha256.New, code, []byte("LUMEN-PAIR-1"), 4096, 68)
	if err != nil {
		return Key{}, err
	}
	return fromRaw(b), nil
}

func (k Key) MarshalText() ([]byte, error) {
	if !k.Valid() {
		return nil, nil
	}
	b := append(append(k.id[:], k.ask[:]...), k.ans[:]...)
	return []byte(base64.StdEncoding.EncodeToString(b)), nil
}

func (k *Key) UnmarshalText(t []byte) error {
	*k = Key{}
	if len(t) == 0 {
		return nil
	}
	b, err := base64.StdEncoding.DecodeString(string(t))
	// A damaged key must not stop the filter from starting: it only means that
	// the computer has to be linked to the LUMEN again.
	if err == nil && len(b) == 68 {
		*k = fromRaw(b)
	}
	return nil
}

func gcm(key [32]byte) cipher.AEAD {
	b, _ := aes.NewCipher(key[:]) // cannot fail: the size is right
	g, _ := cipher.NewGCM(b)
	return g
}

var lastNonce atomic.Int64

// newNonce never repeats and always grows: 8 bytes of clock, then 4 random ones.
// The LUMEN uses the order to tell a new question from a recorded one.
func newNonce() []byte {
	n := time.Now().UnixNano()
	for {
		old := lastNonce.Load()
		if n <= old {
			n = old + 1
		}
		if lastNonce.CompareAndSwap(old, n) {
			break
		}
	}
	b := binary.BigEndian.AppendUint64(make([]byte, 0, 12), uint64(n))
	b = b[:12]
	_, _ = rand.Read(b[8:])
	return b
}

// Exchange sends one sealed question to addr. Anything that does not open with
// our key is ignored, as if nobody had answered.
func (k Key) Exchange(ctx context.Context, addr string, m *dns.Msg) (*dns.Msg, error) {
	if !k.Valid() {
		return nil, errors.New("sem chave")
	}
	wire, err := m.Pack()
	if err != nil {
		return nil, err
	}
	head := append([]byte("LMN1"), k.id[:]...)
	nonce := newNonce()
	head = append(head, nonce...)
	aad := append(append([]byte("LMN2"), k.id[:]...), nonce...)

	c, err := (&net.Dialer{}).DialContext(ctx, "udp4", addr)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	end := time.Now().Add(sealWait)
	if d, ok := ctx.Deadline(); ok && d.Before(end) {
		end = d
	}
	_ = c.SetDeadline(end)
	if _, err = c.Write(gcm(k.ask).Seal(head, nonce, wire, head)); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	for {
		n, err := c.Read(buf)
		if err != nil {
			return nil, err
		}
		if n < 32 || string(buf[:4]) != "LMN2" {
			continue
		}
		p, err := gcm(k.ans).Open(nil, buf[4:16], buf[16:n], aad)
		r := new(dns.Msg)
		if err == nil && r.Unpack(p) == nil && r.Id == m.Id && r.Response {
			return r, nil
		}
	}
}

// Probe checks that our LUMEN is at ip, and reads the family's profile from it.
func (k Key) Probe(ctx context.Context, ip string) (catholic bool, err error) {
	return k.probe(ctx, net.JoinHostPort(ip, SealPort))
}

func (k Key) probe(ctx context.Context, addr string) (catholic bool, err error) {
	for range 2 {
		m := new(dns.Msg)
		m.SetQuestion(profileName, dns.TypeTXT)
		if About != "" {
			o := &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT}}
			o.SetUDPSize(1232)
			o.Option = []dns.EDNS0{&dns.EDNS0_LOCAL{Code: aboutOption, Data: []byte(About)}}
			m.Extra = []dns.RR{o}
		}
		var r *dns.Msg
		if r, err = k.Exchange(ctx, addr, m); err != nil {
			continue
		}
		for _, rr := range r.Answer {
			if t, ok := rr.(*dns.TXT); ok && len(t.Txt) == 1 {
				return t.Txt[0] == "catholic=1", nil
			}
		}
		return false, errors.New("resposta inesperada do LUMEN")
	}
	return false, err
}
