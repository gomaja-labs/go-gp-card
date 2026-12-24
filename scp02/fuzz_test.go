package scp02

import (
	"bytes"
	"crypto/cipher"
	"crypto/des"
	"errors"
	"testing"

	"github.com/gomaja-labs/go-uicc/apdu"
)

// GPCS v2.3.1 §§E.4.4, E.4.6. Recover the command with the fixed
// session key. Neither explicit option changes the response data.
func FuzzSecureExchange(f *testing.F) {
	for i := range vectors {
		for _, n := range []int{0, 1, 7, 8, 9, 239, 240, 247, 248} {
			f.Add(byte(i), true, bytes.Repeat([]byte{0x80}, n), []byte{1, 2})
			f.Add(byte(i), false, make([]byte, n), []byte{})
		}
	}
	f.Fuzz(func(t *testing.T, index byte, encrypt bool, data, reply []byte) {
		if len(data) > 512 || len(reply) > 256 {
			return
		}
		v := vectors[int(index)%len(vectors)]
		level := CMAC
		if encrypt {
			level |= CDecryption
		}
		s := established(t, v, level)
		input := bytes.Clone(data)
		c, err := s.Wrap(apdu.Command{CLA: 0x80, INS: 0xe8, Data: input, Le: 256})
		if !bytes.Equal(input, data) {
			t.Fatal("command input changed")
		}
		n := len(data)
		if encrypt && n != 0 {
			n = (n/8 + 1) * 8
		}
		if n+8 > 255 {
			if !errors.Is(err, apdu.ErrLength) || len(c.Data) != 0 {
				t.Fatal("short Lc", err)
			}
			return
		}
		clear(input)
		if err != nil || c.CLA != 0x84 || len(c.Data) != n+8 {
			t.Fatal("protected command", err)
		}
		plain := c.Data[:n]
		if encrypt && n != 0 {
			key := hexBytes(v.enc)
			b, err := des.NewTripleDESCipher(append(key, key[:8]...))
			if err != nil {
				t.Fatal(err)
			}
			cipher.NewCBCDecrypter(b, make([]byte, 8)).CryptBlocks(plain, plain)
			if plain[len(data)] != 0x80 || !bytes.Equal(plain[len(data)+1:], make([]byte, n-len(data)-1)) {
				t.Fatal("padding")
			}
		}
		if !bytes.Equal(plain[:len(data)], data) {
			t.Fatal("command round trip")
		}
		raw := bytes.Clone(reply)
		r, err := s.Unwrap(apdu.Response{SW: 0x9000, Data: raw})
		clear(raw)
		if err != nil || r.SW != 0x9000 || !bytes.Equal(r.Data, reply) {
			t.Fatal("response round trip", err)
		}
	})
}
