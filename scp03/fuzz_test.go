package scp03

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"testing"

	"github.com/gomaja-labs/go-gp-card/internal/cmac"
	"github.com/gomaja-labs/go-uicc/apdu"
)

func FuzzInitializeUpdate(f *testing.F) {
	for i, v := range vectors {
		f.Add(uint8(i), hexBytes(v.update))
	}
	f.Add(byte(0), []byte{})
	f.Fuzz(func(t *testing.T, index uint8, b []byte) {
		v := vectors[int(index)%len(vectors)]
		s := start(t, v, config(t, v))
		a, err := s.ExternalAuthenticate(apdu.Response{SW: 0x9000, Data: b})
		if err != nil {
			if len(a.Data) != 0 {
				t.Fatal("host cryptogram returned after rejection")
			}
			if _, err = s.ExternalAuthenticate(initResponse(v)); !errors.Is(err, ErrState) {
				t.Fatal("reused failed handshake")
			}
			return
		}
		u, err := ParseInitializeUpdate(b)
		if err != nil || u.Mode != v.mode || u.Version != 0x32 || !bytes.Equal(wire(t, a), hexBytes(v.auth)) {
			t.Fatal("inconsistent authentication")
		}
	})
}

func FuzzSecureResponse(f *testing.F) {
	for i, v := range vectors {
		f.Add(uint8(i), hexBytes(v.steps[0].response))
	}
	f.Add(byte(0), []byte{0x69, 0x85})
	f.Add(byte(0), []byte{0x90, 0})
	f.Fuzz(func(t *testing.T, index uint8, b []byte) {
		if len(b) > 259 {
			return
		}
		r, err := apdu.ParseResponse(b)
		if err != nil {
			return
		}
		v := vectors[int(index)%len(vectors)]
		s := active(t, v)
		if _, err = s.Wrap(apdu.Command{CLA: 0x80, INS: 0xca, P2: 0xe0, Le: 256}); err != nil {
			t.Fatal(err)
		}
		out, err := s.Unwrap(r)
		if err != nil {
			if len(out.Data) != 0 {
				t.Fatal("plaintext released on error")
			}
			if _, err = s.DEK(); !errors.Is(err, ErrState) {
				t.Fatal("session still active")
			}
			return
		}
		if out.SW != r.SW || len(out.Data) > len(r.Data) {
			t.Fatal("invalid decoded response")
		}
		if r.SW == 0x9000 || r.SW.SW1() == 0x62 || r.SW.SW1() == 0x63 {
			if len(r.Data) < int(v.mode) {
				t.Fatal("missing response MAC")
			}
		} else if len(r.Data) != 0 {
			t.Fatal("unprotected data accepted")
		}
	})
}

// Recover the first encrypted command with the independent session key
// vectors. This covers the 16-byte padding and short-Lc boundaries in S8
// and S16, including an empty command that still advances the counter.
func FuzzSecureCommand(f *testing.F) {
	for i := range vectors {
		for _, n := range []int{0, 1, 15, 16, 17, 223, 224, 239, 240, 255} {
			f.Add(byte(i), bytes.Repeat([]byte{0x80}, n))
		}
	}
	f.Fuzz(func(t *testing.T, index byte, data []byte) {
		if len(data) > 512 {
			return
		}
		v := vectors[int(index)%len(vectors)]
		s := active(t, v)
		original := bytes.Clone(data)
		c, err := s.Wrap(apdu.Command{CLA: 0x80, INS: 0xe8, P1: 0x80, Data: data, Le: 256})
		if !bytes.Equal(data, original) {
			t.Fatal("changed input")
		}
		padded := 0
		if len(data) > 0 {
			padded = (len(data)/16 + 1) * 16
		}
		if padded+int(v.mode) > 255 {
			if !errors.Is(err, apdu.ErrLength) || len(c.Data) > 0 {
				t.Fatal("oversized command", err)
			}
			if _, err = s.DEK(); err != nil {
				t.Fatal("length error consumed state", err)
			}
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := apdu.ParseCommand(wire(t, c))
		if err != nil || parsed.CLA != 0x84 || parsed.INS != 0xe8 || parsed.P1 != 0x80 || parsed.Le != 256 || parsed.Extended || len(parsed.Data) != padded+int(v.mode) {
			t.Fatal("invalid protected header", err)
		}
		if len(data) == 0 {
			return
		}
		b, err := aes.NewCipher(hexBytes(v.enc))
		if err != nil {
			t.Fatal(err)
		}
		iv := make([]byte, 16)
		iv[15] = 1
		b.Encrypt(iv, iv)
		plaintext := make([]byte, padded)
		cipher.NewCBCDecrypter(b, iv).CryptBlocks(plaintext, parsed.Data[:padded])
		want := make([]byte, padded)
		copy(want, data)
		want[len(data)] = 0x80
		if !bytes.Equal(plaintext, want) {
			t.Fatal("incorrect command padding or counter")
		}
	})
}

// Generate complete responses to exercise both sides of the short APDU
// boundary with the known session keys. Amendment D review §§6.2.3–7.
func FuzzEncryptedExchange(f *testing.F) {
	for i := range vectors {
		for _, n := range []int{0, 1, 15, 16, 17, 223, 224, 239, 240} {
			f.Add(byte(i), byte(n), bytes.Repeat([]byte{0x80}, n))
		}
	}
	f.Fuzz(func(t *testing.T, index, selector byte, plain []byte) {
		if len(plain) > 256 {
			return
		}
		v := vectors[int(index)%len(vectors)]
		s := active(t, v)
		block := func(raw string) cipher.Block {
			k, err := aes.NewCipher(hexBytes(raw))
			if err != nil {
				t.Fatal(err)
			}
			return k
		}
		mac := block(v.mac)
		auth := hexBytes(v.auth)
		chain := cmac.Sum(mac, append(make([]byte, 16), auth[:len(auth)-int(v.mode)]...))
		c := apdu.Command{CLA: 0x80, INS: 0xe8, Data: bytes.Repeat([]byte{selector}, int(selector)%224), Le: 256}
		wrapped, err := s.Wrap(c)
		if err != nil {
			t.Fatal(err)
		}
		raw := wire(t, wrapped)
		chain = cmac.Sum(mac, append(chain[:], raw[:len(raw)-1-int(v.mode)]...))
		if !bytes.Equal(chain[:v.mode], raw[len(raw)-1-int(v.mode):len(raw)-1]) {
			t.Fatal("command chain")
		}
		sw := []apdu.StatusWord{0x9000, 0x6283, 0x6310}[selector%3]
		var data []byte
		if len(plain) > 0 {
			data = make([]byte, (len(plain)/16+1)*16)
			copy(data, plain)
			data[len(plain)] = 0x80
			enc := block(v.enc)
			iv := make([]byte, 16)
			iv[0], iv[15] = 0x80, 1
			enc.Encrypt(iv, iv)
			cipher.NewCBCEncrypter(enc, iv).CryptBlocks(data, data)
		}
		input := append(chain[:], data...)
		tag := cmac.Sum(block(v.rmac), append(input, sw.SW1(), sw.SW2()))
		data = append(data, tag[:v.mode]...)
		saved := bytes.Clone(data)
		out, err := s.Unwrap(apdu.Response{SW: sw, Data: data})
		if !bytes.Equal(data, saved) {
			t.Fatal("changed wire response")
		}
		clear(data)
		if len(data) > 256 {
			if !errors.Is(err, ErrResponse) || len(out.Data) != 0 {
				t.Fatal("short response limit", err)
			}
		} else if err != nil || out.SW != sw || !bytes.Equal(out.Data, plain) {
			t.Fatal("response round trip", err)
		}
	})
}
