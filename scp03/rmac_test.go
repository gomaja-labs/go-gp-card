package scp03

import (
	"bytes"
	"errors"
	"testing"

	"github.com/gomaja-labs/go-uicc/apdu"
)

// S8 exchanges with independent wire values. Each one authenticates,
// begins additional protection, reads, fails to end, reads again,
// ends successfully and reads at the original negotiated level.
func TestTemporaryResponseProtection(t *testing.T) {
	for _, test := range []struct {
		base, extra SecurityLevel
		steps       []exchange
	}{
		{0x1, 0x10, []exchange{
			{"8482010010b69f5b9d6c4d77df6481c33c730c4818", "9000"},
			{"847a10010c03010203a3c1957459e95799", "9000"},
			{"84ca00e00850f152a0ceef5e9c00", "e0001ced41544aea3c5f9000"},
			{"84780003089e9b8f8f2b5086cf00", "6985"},
			{"84ca00e008472822135595447f00", "e000655e017a620a7c559000"},
			{"8478000308f7a697ce5b117d0a00", "e82d30cca2df0fe29000"},
			{"84ca00e0088c082e776404f02f00", "e0009000"},
		}},
		{0x3, 0x30, []exchange{
			{"8482030010b69f5b9d6c4d77df85f9a66c7399b82d", "9000"},
			{"847a30011850c8baf15fdddbaeb1f38ce706ab6cbfe07f1dfb59024108", "9000"},
			{"84ca00e00850e36997839431f400", "b8ab9e9a824eefa30e72ea9bdfbeea23023da3cd791c34a49000"},
			{"847800030829223faef6d1e87a00", "6985"},
			{"84ca00e00890bdaeeb6c0e8bdd00", "26b5418381a130f7a9be45ffd6471e410047cd5977f3e37e9000"},
			{"8478000308972e61fa82c5a19600", "0d90654b6be9635c9000"},
			{"84ca00e0089e6cb165be7dc34e00", "e0009000"},
		}},
		{0x13, 0x30, []exchange{
			{"8482130010b69f5b9d6c4d77df0fa23f71d7f10e16", "9000"},
			{"847a30011850c8baf15fdddbaeb1f38ce706ab6cbffdd8bb9b2e81d4bb", "bdf9e5bc35c31f519000"},
			{"84ca00e008bc53fc8a192b9ae200", "b8ab9e9a824eefa30e72ea9bdfbeea23b3429b2b6f792fae9000"},
			{"8478000308a20f96e7679a980300", "6985"},
			{"84ca00e00859bc13aef66ab9d100", "26b5418381a130f7a9be45ffd6471e415f614c50356431a89000"},
			{"8478000308f4bbad9e69c16ae400", "c10ae8b6200d12a49000"},
			{"84ca00e00825ce2ddfe61ac3b500", "e00068882bb4eb57e82a9000"},
		}},
	} {
		v := vectors[0]
		cfg := config(t, v)
		cfg.Level = test.base
		s := start(t, v, cfg)
		cfg.Keys.Zero()
		begin, err := BeginRMAC(test.extra, []byte{1, 2, 3})
		if err != nil {
			t.Fatal(err)
		}
		read := apdu.Command{CLA: 0x80, INS: 0xca, P2: 0xe0, Le: 256}
		commands := []apdu.Command{begin, read, EndRMAC(), read, EndRMAC(), read}
		for i, step := range test.steps {
			r, err := apdu.ParseResponse(hexBytes(step.response))
			if err != nil {
				t.Fatal(err)
			}
			if i == 0 {
				c, err := s.ExternalAuthenticate(initResponse(v))
				if err != nil || !bytes.Equal(wire(t, c), hexBytes(step.command)) {
					t.Fatal("handshake", err)
				}
				if err = s.Confirm(r); err != nil {
					t.Fatal(err)
				}
				if _, err = s.Wrap(EndRMAC()); !errors.Is(err, ErrConfig) {
					t.Fatal("end before begin", err)
				}
				continue
			}
			if i == 2 {
				if _, err = s.Wrap(begin); !errors.Is(err, ErrConfig) {
					t.Fatal("nested begin", err)
				}
				// END would be legal here with class 80. Reject class 90
				// without advancing the MAC or changing the response level.
				end := EndRMAC()
				end.CLA = 0x90
				if _, err = s.Wrap(end); !errors.Is(err, ErrConfig) {
					t.Fatal("chained END accepted", err)
				}
			}
			c := commands[i-1]
			var got apdu.Response
			if test.base == 3 {
				tx := link(func(w apdu.Command) (apdu.Response, error) {
					if !bytes.Equal(wire(t, w), hexBytes(step.command)) {
						t.Fatalf("step %d: %x", i, wire(t, w))
					}
					return r, nil
				})
				got, err = s.Transmit(t.Context(), tx, c, 0)
			} else {
				w, wrapErr := s.Wrap(c)
				if wrapErr != nil || !bytes.Equal(wire(t, w), hexBytes(step.command)) {
					t.Fatalf("step %d: %x %v", i, wire(t, w), wrapErr)
				}
				got, err = s.Unwrap(r)
			}
			var want []byte
			if c.INS == 0xca {
				want = []byte{0xe0, 0}
			}
			if err != nil || got.SW != r.SW || !bytes.Equal(got.Data, want) {
				t.Fatalf("base %02x, step %d: %+v %v", test.base, i, got, err)
			}
		}
	}
}

func responseTestChannel(t *testing.T, level SecurityLevel, option byte) *Session {
	t.Helper()
	v := vectors[0]
	cfg := config(t, v)
	cfg.Level = level
	cfg.AllowPlaintext = level == 0
	s := start(t, v, cfg)
	cfg.Keys.Zero()
	r := initResponse(v)
	r.Data[12] = option
	if _, err := s.ExternalAuthenticate(r); err != nil {
		t.Fatal(err)
	}
	if err := s.Confirm(apdu.Response{SW: 0x9000}); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestResponseProtectionPolicy(t *testing.T) {
	for _, tc := range []struct {
		base   SecurityLevel
		option byte
		extra  SecurityLevel
	}{
		{0, 0x60, RMAC},
		{CMAC, 0x60, RMAC | REncryption},
		{CMAC, 0, RMAC},
		{3, 0x20, RMAC | REncryption},
		{CMAC | RMAC, 0x60, RMAC},
		{full, 0x60, RMAC | REncryption},
	} {
		s := responseTestChannel(t, tc.base, tc.option)
		c, err := BeginRMAC(tc.extra, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = s.Wrap(c); !errors.Is(err, ErrConfig) {
			t.Fatal(tc, err)
		}
		if _, err = s.DEK(); err != nil {
			t.Fatal("local error consumed channel state")
		}
	}
	for i := range 256 {
		_, err := BeginRMAC(SecurityLevel(i), nil)
		if (err == nil) != (i == 0x10 || i == 0x30) {
			t.Fatal(i, err)
		}
	}
	s := responseTestChannel(t, CMAC, 0x60)
	for _, n := range []int{0, 1, 127, 128, 245, 246} {
		b := bytes.Repeat([]byte{1}, n)
		c, err := BeginRMAC(RMAC, b)
		if n == 246 {
			if !errors.Is(err, apdu.ErrLength) {
				t.Fatal(err)
			}
			continue
		}
		clear(b)
		if n > 0 && c.Data[len(c.Data)-1] != 1 {
			t.Fatal("aliased challenge")
		}
		if n >= 128 && !bytes.Equal(c.Data[:2], []byte{0x81, byte(n)}) {
			t.Fatal(n, c.Data)
		}
		if _, err = s.Wrap(c); err != nil {
			t.Fatal(n, err)
		}
		// A refused BEGIN leaves the original response level intact.
		if _, err = s.Unwrap(apdu.Response{SW: 0x6985}); err != nil {
			t.Fatal(err)
		}
	}
	for _, bad := range []apdu.Command{
		{CLA: 0x80, INS: 0x7a, P1: 0x10, P2: 1, Data: []byte{0x81, 0}},
		{CLA: 0x80, INS: 0x7a, P1: 0x10, P2: 1, Data: []byte{2, 1}},
		{CLA: 0x80, INS: 0x7a, P1: 0x10, P2: 1},
		{CLA: 0x80, INS: 0x7a, P1: 0x15, P2: 1, Data: []byte{0}},
		{CLA: 0x80, INS: 0x7a, P1: 0x10, P2: 2, Data: []byte{0}},
		{CLA: 0x80, INS: 0x7a, P1: 0x10, P2: 1, Data: []byte{0}, Le: 256},
	} {
		if _, err := s.Wrap(bad); !errors.Is(err, ErrConfig) {
			t.Fatal(bad, err)
		}
	}
	begin, err := BeginRMAC(RMAC, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.Wrap(begin); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Unwrap(apdu.Response{Data: []byte{1}, SW: 0x9000}); !errors.Is(err, ErrResponse) {
		t.Fatal("invalid BEGIN response", err)
	}
}

func TestRMACClassAndUpgrade(t *testing.T) {
	begin, err := BeginRMAC(RMAC|REncryption, []byte{1, 2, 3})
	if err != nil {
		t.Fatal(err)
	}
	for _, control := range []apdu.Command{begin, EndRMAC()} {
		s := responseTestChannel(t, 0x13, 0x60)
		control.CLA = 0x90
		called := false
		tx := link(func(apdu.Command) (apdu.Response, error) {
			called = true
			return apdu.Response{SW: 0x9000}, nil
		})
		if _, err := s.Transmit(t.Context(), tx, control, 0); !errors.Is(err, ErrConfig) || called {
			t.Errorf("transmitted invalid control %02x: called=%t, err=%v", control.INS, called, err)
		}
	}
	for _, base := range []SecurityLevel{0x03, 0x13} {
		for _, le := range []int{1, 8, 255, 256} {
			s := responseTestChannel(t, base, 0x60)
			begin.Le = le
			out, err := s.Wrap(begin)
			if base != 0x13 || le != 256 {
				if !errors.Is(err, ErrConfig) {
					t.Errorf("base=%02x Le=%d, err=%v", base, le, err)
				}
				continue
			}
			// Le is outside the C-MAC. The response is still authenticated
			// at the original 13 level until this BEGIN completes.
			if err != nil || !bytes.Equal(wire(t, out), hexBytes("847a30011850c8baf15fdddbaeb1f38ce706ab6cbffdd8bb9b2e81d4bb00")) {
				t.Fatal("R-MAC upgrade with Le", err)
			}
			if _, err := s.Unwrap(apdu.Response{SW: 0x9000, Data: hexBytes("bdf9e5bc35c31f51")}); err != nil {
				t.Fatal(err)
			}
			if _, err := s.Wrap(apdu.Command{CLA: 0x80, INS: 0xca, P2: 0xe0, Le: 256}); err != nil {
				t.Fatal(err)
			}
			got, err := s.Unwrap(apdu.Response{SW: 0x9000, Data: hexBytes("b8ab9e9a824eefa30e72ea9bdfbeea23b3429b2b6f792fae")})
			if err != nil || !bytes.Equal(got.Data, []byte{0xe0, 0}) {
				t.Fatal("upgrade did not enable R-ENC", err)
			}
		}
	}
}

func TestEndRequiresMAC(t *testing.T) {
	s := responseTestChannel(t, CMAC, 0x60)
	begin, err := BeginRMAC(RMAC, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.Wrap(begin); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Unwrap(apdu.Response{SW: 0x9000}); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Wrap(EndRMAC()); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Unwrap(apdu.Response{SW: 0x9000}); !errors.Is(err, ErrAuthentication) {
		t.Fatal("ended without MAC", err)
	}
	if _, err = s.DEK(); !errors.Is(err, ErrState) {
		t.Fatal("channel remained open")
	}
}

func TestAmbiguousBeginRMAC(t *testing.T) {
	begin, err := BeginRMAC(RMAC, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, sw := range []apdu.StatusWord{0x9110, 0x9200, 0x6283, 0x6310} {
		s := responseTestChannel(t, CMAC, 0x60)
		if _, err := s.Wrap(begin); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Unwrap(apdu.Response{SW: sw}); !errors.Is(err, ErrResponse) {
			t.Errorf("BEGIN R-MAC accepted %v: %v", sw, err)
		}
		if _, err := s.DEK(); !errors.Is(err, ErrState) {
			t.Errorf("session survived %v: %v", sw, err)
		}
	}
}
