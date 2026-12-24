package scp02

import (
	"testing"

	"github.com/gomaja-labs/go-uicc/apdu"
)

func established(t testing.TB, v vector, level SecurityLevel) *Session {
	t.Helper()
	cfg := config(t, v)
	defer cfg.Keys.Zero()
	cfg.Level = level
	s := begin(t, cfg)
	if _, err := s.ExternalAuthenticate(apdu.Response{SW: 0x9000, Data: hexBytes(v.update)}); err != nil {
		t.Fatal(err)
	}
	if err := s.Confirm(apdu.Response{SW: 0x9000}); err != nil {
		t.Fatal(err)
	}
	return s
}

func BenchmarkWrapUnwrap(b *testing.B) {
	for _, tc := range []struct {
		name  string
		level SecurityLevel
	}{{"MAC", CMAC}, {"ENC", CMAC | CDecryption}} {
		b.Run(tc.name, func(b *testing.B) {
			s := established(b, vectors[0], tc.level)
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
