package scp03

import (
	"bytes"
	"crypto/aes"
	"errors"
	"testing"

	"github.com/gomaja-labs/go-uicc/apdu"
)

// Adapt the card cryptogram to Open's fresh host challenge. The manual
// handshake tests separately check fixed, independent known answers.
func TestOpenT0(t *testing.T) {
	for _, v := range vectors {
		cfg := config(t, v)
		cfg.Channel = 19
		s, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		mac, err := aes.NewCipher(cfg.Keys.Keys[1].Bytes())
		cfg.Keys.Zero()
		if err != nil {
			t.Fatal(err)
		}
		width := int(v.mode)
		data := hexBytes(v.update)
		var hostProof []byte
		calls := 0
		tx := link(func(c apdu.Command) (apdu.Response, error) {
			calls++
			raw := wire(t, c)
			switch calls {
			case 1:
				if len(raw) != 6+width || !bytes.Equal(raw[:5], []byte{0xcf, 0x50, 0x32, 0, byte(width)}) || raw[len(raw)-1] != 0 {
					t.Fatalf("INITIALIZE UPDATE %x", raw)
				}
				ctx := append(bytes.Clone(c.Data), data[13:13+width]...)
				sk, err := aes.NewCipher(derive(mac, 6, v.size, ctx))
				if err != nil {
					t.Fatal(err)
				}
				copy(data[13+width:], derive(sk, 0, width, ctx))
				hostProof = derive(sk, 1, width, ctx)
				return apdu.Response{SW: 0x6100}, nil
			case 2:
				if !bytes.Equal(raw, hexBytes("4fc0000000")) {
					t.Fatalf("first GET RESPONSE %x", raw)
				}
				return apdu.Response{SW: 0x6100 + apdu.StatusWord(len(data)-10), Data: data[:10]}, nil
			case 3:
				if !bytes.Equal(raw, []byte{0x4f, 0xc0, 0, 0, byte(len(data) - 10)}) {
					t.Fatalf("second GET RESPONSE %x", raw)
				}
				return apdu.Response{SW: 0x9000, Data: data[10:]}, nil
			case 4:
				if len(raw) != 5+2*width || !bytes.Equal(raw[:5], []byte{0xef, 0x82, 0x33, 0, byte(2 * width)}) || !bytes.Equal(c.Data[:width], hostProof) {
					t.Fatalf("EXTERNAL AUTHENTICATE with incorrect header or proof")
				}
				return apdu.Response{SW: 0x9000}, nil
			default:
				t.Fatal("unexpected APDU")
				return apdu.Response{}, nil
			}
		})
		if err := s.Open(t.Context(), tx); err != nil || calls != 4 {
			t.Fatalf("open: calls=%d, err=%v", calls, err)
		}
		if err := s.Open(t.Context(), tx); !errors.Is(err, ErrState) {
			t.Fatal("repeated open", err)
		}
		dek, err := s.DEK()
		if err != nil {
			t.Fatal(err)
		}
		dek.Zero()
		s.Zero()
	}
}
