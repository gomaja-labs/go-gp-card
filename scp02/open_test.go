package scp02

import (
	"bytes"
	"context"
	"testing"

	"github.com/gomaja-labs/go-uicc/apdu"
)

type link func(apdu.Command) (apdu.Response, error)

func (fn link) Transmit(_ context.Context, c apdu.Command) (apdu.Response, error) { return fn(c) }

func TestOpenT0(t *testing.T) {
	for _, v := range vectors {
		cfg := config(t, v)
		cfg.Channel = 2
		s, err := New(LegacyOptIn, cfg)
		cfg.Keys.Zero()
		if err != nil {
			t.Fatal(err)
		}
		data := hexBytes(v.update)
		var proof [8]byte
		calls := 0
		tx := link(func(c apdu.Command) (apdu.Response, error) {
			calls++
			raw := wire(t, c)
			switch calls {
			case 1:
				if len(raw) != 14 || !bytes.Equal(raw[:5], hexBytes("82502f0008")) || raw[13] != 0 {
					t.Fatalf("INITIALIZE UPDATE %x", raw)
				}
				// The SCP02 session key only depends on the sequence counter.
				enc := hexBytes(v.enc)
				card, err := cryptogram(enc, c.Data, data[12:20])
				if err != nil {
					t.Fatal(err)
				}
				copy(data[20:], card[:])
				proof, err = cryptogram(enc, data[12:20], c.Data)
				if err != nil {
					t.Fatal(err)
				}
				return apdu.Response{SW: 0x611c}, nil
			case 2:
				if !bytes.Equal(raw, hexBytes("02c000001c")) {
					t.Fatalf("GET RESPONSE %x", raw)
				}
				return apdu.Response{SW: 0x9000, Data: data}, nil
			case 3:
				if len(raw) != 21 || !bytes.Equal(raw[:5], hexBytes("8682030010")) || !bytes.Equal(c.Data[:8], proof[:]) {
					t.Fatal("EXTERNAL AUTHENTICATE with incorrect header or proof")
				}
				return apdu.Response{SW: 0x9000}, nil
			default:
				t.Fatal("unexpected APDU")
				return apdu.Response{}, nil
			}
		})
		if err := s.Open(t.Context(), tx); err != nil || calls != 3 {
			t.Fatalf("open: calls=%d, err=%v", calls, err)
		}
		dek, err := s.DEK()
		if err != nil {
			t.Fatal(err)
		}
		dek.Zero()
		s.Zero()
	}
}
