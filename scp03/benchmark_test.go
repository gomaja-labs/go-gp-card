package scp03

import (
	"bytes"
	"testing"

	"github.com/gomaja-labs/go-gp-card/internal/sm"
	"github.com/gomaja-labs/go-gp-card/keyset"
	"github.com/gomaja-labs/go-uicc/apdu"
)

func BenchmarkWrapUnwrap(b *testing.B) {
	for _, tc := range []struct {
		name  string
		level SecurityLevel
		v     vector
	}{{"S8-MAC", CMAC, vectors[0]}, {"S8-ENC", CMAC | CDecryption, vectors[0]}, {"S16-ENC", CMAC | CDecryption, vectors[2]}} {
		b.Run(tc.name, func(b *testing.B) {
			cfg := config(b, tc.v)
			defer cfg.Keys.Zero()
			cfg.Level = tc.level
			s := start(b, tc.v, cfg)
			if _, err := s.ExternalAuthenticate(initResponse(tc.v)); err != nil {
				b.Fatal(err)
			}
			if err := s.Confirm(apdu.Response{SW: 0x9000}); err != nil {
				b.Fatal(err)
			}
			c := apdu.Command{CLA: 0x80, INS: 0xe8, Data: make([]byte, 192), Le: 256}
			r := apdu.Response{SW: 0x9000, Data: make([]byte, 16)}
			b.ReportAllocs()
			for b.Loop() {
				if _, err := s.Wrap(c); err != nil {
					b.Fatal(err)
				}
				if _, err := s.Unwrap(r); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// Replay the first protected response. Verification leaves the command
// chain and counter unchanged, so setup stays outside the timed loop.
func BenchmarkVerifyEncrypted(b *testing.B) {
	v := vectors[0]
	cfg := config(b, v)
	defer cfg.Keys.Zero()
	keys, err := sm.CopyKeys(cfg.Keys, keyset.AES)
	if err != nil {
		b.Fatal(err)
	}
	e := engine{keys: keys, version: cfg.Keys.Version, mode: v.mode, level: full, aid: cfg.AID}
	defer e.Zero()
	if _, err = e.Authenticate(challenge(v), initResponse(v).Data); err != nil {
		b.Fatal(err)
	}
	if _, err = e.Protect(apdu.Command{CLA: 0x80, INS: 0xca, P2: 0xe0, Le: 256}); err != nil {
		b.Fatal(err)
	}
	r, err := apdu.ParseResponse(hexBytes(v.steps[0].response))
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := e.Verify(apdu.Response{SW: r.SW, Data: bytes.Clone(r.Data)}); err != nil {
			b.Fatal(err)
		}
	}
}
