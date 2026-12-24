package scp02

import (
	"bytes"
	"crypto/cipher"
	"crypto/des"
	"errors"
	"fmt"
	"testing"

	"github.com/gomaja-labs/go-gp-card/cmd"
	"github.com/gomaja-labs/go-gp-card/internal/testutil"
	"github.com/gomaja-labs/go-gp-card/keyset"
	"github.com/gomaja-labs/go-uicc/aid"
	"github.com/gomaja-labs/go-uicc/apdu"
)

var hexBytes = testutil.Hex
var host = hexBytes("a0a1a2a3a4a5a6a7")

type vector struct {
	impl                        Implementation
	enc, mac, dek, update, auth string
	wrapped                     [3]string
}

// Synthetic two-key triple DES and retail MAC known answers, including
// the encrypted chaining value and the i=55 challenge over the AID.
var vectors = []vector{
	{I15, "02a64e41a9c705bd0f1853c27c2a13ec", "2287688f6d844123375f69595e44ba73", "2e259db1c559ec1180046dbab5a8181c", "000102030405060708092f020102b0b1b2b3b4b536725e5ac697071a", "848203001025d586c4b1a1f44227fc84d5ccf7318d",
		[3]string{"84ca00e0088dc6fe9c8bf6022c00",
			"84e29001201c9d4fcae64706919a44ddc6a1892b7a751a86561a782a59bf51edb3cca2c95b00",
			"84e88002109cbea605c80d564e033bf79e15eed53e00"}},
	{I55, "02a64e41a9c705bd0f1853c27c2a13ec", "2287688f6d844123375f69595e44ba73", "2e259db1c559ec1180046dbab5a8181c", "000102030405060708092f0201023b5ea8932ba710107baef4130d50", "84820300107011d3804031f69515095c60239ddc33",
		[3]string{"84ca00e0080c0efb3e66d7db3400",
			"84e29001201c9d4fcae64706919a44ddc6a1892b7a751a86561a782a590289efe7728fbecb00",
			"84e88002109cbea605c80d564e9e5a2c095b40a88300"}},
}

func config(t testing.TB, v vector) Config {
	t.Helper()
	var keys []keyset.Key
	for id := 1; id <= 3; id++ {
		p := 32 * (id - 1)
		k, err := keyset.NewKey(byte(id), keyset.DES, testutil.Sequence(96)[p:p+16])
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, k)
	}
	return Config{Keys: keyset.KeySet{Version: 0x2f, Keys: keys}, Implementation: v.impl,
		Level: CMAC | CDecryption, AID: aid.AID(hexBytes("a000000151000000"))}
}

func wire(t testing.TB, c apdu.Command) []byte {
	t.Helper()
	data, err := c.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func begin(t testing.TB, c Config) *Session {
	t.Helper()
	s, err := New(LegacyOptIn, c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Zero)
	update, err := s.InitializeUpdate(host)
	if err != nil || !bytes.Equal(wire(t, update), hexBytes("80502f0008a0a1a2a3a4a5a6a700")) {
		t.Fatal("INITIALIZE UPDATE", err)
	}
	return s
}

func TestFactoryKeyVersion(t *testing.T) {
	v := vectors[0]
	for _, first := range []bool{false, true} {
		cfg := config(t, v)
		cfg.FirstAvailable = first
		cfg.Keys.Version = 0xff
		s, err := New(LegacyOptIn, cfg)
		cfg.Keys.Zero()
		if err != nil {
			t.Fatalf("factory configuration: %v", err)
		}
		t.Cleanup(s.Zero)
		c, err := s.InitializeUpdate(host)
		want := byte(0xff)
		if first {
			want = 0
		}
		if err != nil || c.P1 != want {
			t.Fatalf("factory selector %x, err=%v", c.P1, err)
		}
		data := hexBytes(v.update)
		data[10] = 0xff
		u, err := ParseInitializeUpdate(data)
		if err != nil || u.Version != 0xff {
			t.Fatal("factory version not preserved", err)
		}
		a, err := s.ExternalAuthenticate(apdu.Response{SW: 0x9000, Data: data})
		if err != nil || !bytes.Equal(wire(t, a), hexBytes(v.auth)) {
			t.Fatal("factory handshake", err)
		}
		if err := s.Confirm(apdu.Response{SW: 0x9000}); err != nil {
			t.Fatal(err)
		}
		d, err := s.DEK()
		if err != nil || d.Version != 0xff {
			t.Fatal("factory DEK", err)
		}
		d.Zero()
	}
	// A factory KVN never acts as a wildcard for another configured KVN.
	cfg := config(t, v)
	cfg.FirstAvailable = true
	s, err := New(LegacyOptIn, cfg)
	cfg.Keys.Zero()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Zero()
	if _, err := s.InitializeUpdate(host); err != nil {
		t.Fatal(err)
	}
	data := hexBytes(v.update)
	data[10] = 0xff
	if c, err := s.ExternalAuthenticate(apdu.Response{SW: 0x9000, Data: data}); !errors.Is(err, ErrAuthentication) || len(c.Data) != 0 {
		t.Fatal("accepted mismatched KVN", err)
	}
}

func TestIndependentTranscripts(t *testing.T) {
	for _, v := range vectors {
		c := config(t, v)
		for i, want := range []string{v.enc, v.mac, v.dek} {
			got, err := derive(c.Keys.Keys[i].Bytes(), 0x0102, []uint16{0x0182, 0x0101, 0x0181}[i])
			if err != nil || !bytes.Equal(got, hexBytes(want)) {
				t.Fatalf("session key %d mismatch %v", i, err)
			}
		}
		s := begin(t, c)
		c.Keys.Zero()
		if _, err := s.DEK(); !errors.Is(err, ErrState) {
			t.Fatal(err)
		}
		auth, err := s.ExternalAuthenticate(apdu.Response{SW: 0x9000, Data: hexBytes(v.update)})
		if err != nil || !bytes.Equal(wire(t, auth), hexBytes(v.auth)) {
			t.Fatalf("EXTERNAL AUTHENTICATE %x %v", wire(t, auth), err)
		}
		if err = s.Confirm(apdu.Response{SW: 0x9000}); err != nil {
			t.Fatal(err)
		}
		if s.MaxCommandData() != 239 {
			t.Fatal(s.MaxCommandData())
		}
		d, err := s.DEK()
		if err != nil || d.Mode != keyset.LegacySession || d.Version != 0x2f || !bytes.Equal(d.Key.Bytes(), hexBytes(v.dek)) {
			t.Fatal("invalid S-DEK")
		}
		d.Zero()
		for _, cla := range []byte{0x80, 0x90} {
			for _, ins := range []byte{0x7a, 0x78} {
				if _, err = s.Wrap(apdu.Command{CLA: cla, INS: ins}); !errors.Is(err, ErrConfig) {
					t.Fatalf("R-MAC control %02x%02x on unsupported SCP02 option: %v", cla, ins, err)
				}
			}
		}
		for i, cmd := range []apdu.Command{
			{CLA: 0x80, INS: 0xca, P2: 0xe0, Le: 256},
			{CLA: 0x80, INS: 0xe2, P1: 0x90, P2: 1, Data: testutil.Sequence(16), Le: 256},
			{CLA: 0x80, INS: 0xe8, P1: 0x80, P2: 2, Data: testutil.Sequence(3), Le: 256},
		} {
			protected, err := s.Wrap(cmd)
			if err != nil || !bytes.Equal(wire(t, protected), hexBytes(v.wrapped[i])) {
				t.Fatalf("command %d = %x %v", i, wire(t, protected), err)
			}
			reply, err := s.Unwrap(apdu.Response{SW: 0x6310, Data: []byte{1, 2}})
			if err != nil || reply.SW != 0x6310 || !bytes.Equal(reply.Data, []byte{1, 2}) {
				t.Fatal("response mismatch", err)
			}
		}
		if fmt.Sprintf("%v %#v", s, s) != "[REDACTED] [REDACTED]" {
			t.Fatal("session format")
		}
		s.Zero()
		if _, err = s.Wrap(apdu.Command{}); !errors.Is(err, ErrState) {
			t.Fatal("session reused")
		}
	}
}

func TestMigrateToSCP03(t *testing.T) {
	v := vectors[0]
	cfg := config(t, v)
	s := begin(t, cfg)
	cfg.Keys.Zero()
	if _, err := s.ExternalAuthenticate(apdu.Response{SW: 0x9000, Data: hexBytes(v.update)}); err != nil {
		t.Fatal(err)
	}
	if err := s.Confirm(apdu.Response{SW: 0x9000}); err != nil {
		t.Fatal(err)
	}
	dek, err := s.DEK()
	if err != nil {
		t.Fatal(err)
	}
	defer dek.Zero()
	r := cmd.PutKeyRequest{Keys: keyset.KeySet{Version: 0x30}, DEK: dek}
	defer r.Keys.Zero()
	for i := range 3 {
		k, err := keyset.NewKey(byte(i+1), keyset.AES, testutil.Sequence(96)[32*i:32*i+16])
		if err != nil {
			t.Fatal(err)
		}
		r.Keys.Keys = append(r.Keys.Keys, k)
	}
	if c, err := cmd.PutKey(r); !errors.Is(err, keyset.ErrDEK) || c.Data != nil {
		t.Fatal("opening SCP02 implicitly enabled migration", err)
	}
	r.DEK.AllowLegacyMigration = true
	c, err := cmd.PutKey(r)
	// GPCS v2.3.1 §§11.8.2, E.4.7. S-DEK encrypts each AES component
	// separately. The three KCVs belong to the new SCP03 set.
	want := hexBytes("80d800814630" +
		"88111099a6ae0813c1ed9119f7d9959f4b81b803c35280" +
		"8811100549de395572effb66c6836b286f012103840de5" +
		"881110a64e676c5c3761d6ad263251dfb0494103504a7700")
	if err != nil || !bytes.Equal(wire(t, c), want) {
		t.Fatal("SCP03 PUT KEY mismatch", err)
	}
	tx := link(func(w apdu.Command) (apdu.Response, error) {
		// Independent OpenSSL transcript with command encryption and C-MAC.
		protected := hexBytes("84d80081508914c82c15f457a85bcae0fcb4e1093aed1208fa6108c6df8672d6d5572dc094" +
			"779faaff999f0f6fe0e63c6868345b6d8e1d1bea435469b9eba6b851d7bcc1885474c48a4e933119e79b96cc2f2e5c2f00")
		if !bytes.Equal(wire(t, w), protected) {
			t.Fatal("incorrectly protected migration command")
		}
		return apdu.Response{SW: 0x9000, Data: hexBytes("30c35280840de5504a77")}, nil
	})
	reply, err := s.Transmit(t.Context(), tx, c, 0)
	if err != nil || reply.SW != apdu.SWSuccess {
		t.Fatal("sending migration command", err)
	}
	receipt, err := cmd.ParsePutKeyResponse(reply.Data)
	if err != nil || receipt.Verify(r.Keys) != nil {
		t.Fatal("migration key checks", err)
	}
	next, err := s.DEK()
	if err != nil {
		t.Fatal(err)
	}
	defer next.Zero()
	if next.AllowLegacyMigration {
		t.Fatal("migration must be local to the DEK copy")
	}
	r.DEK.Mode, r.DEK.Version, r.CommandVersion = keyset.Remote, 1, 1
	if c, err := cmd.PutKey(r); !errors.Is(err, keyset.ErrDEK) || c.Data != nil {
		t.Fatal("migration option accepted remotely", err)
	}
}

func TestOptInAndOptions(t *testing.T) {
	if I15 != 0x15 || I55 != 0x55 {
		t.Fatal("unexpected SCP02 option assignment")
	}
	v := vectors[1]
	if _, err := New(0, config(t, v)); !errors.Is(err, ErrLegacyDisabled) {
		t.Fatal(err)
	}
	if _, err := New(2, config(t, v)); !errors.Is(err, ErrLegacyDisabled) {
		t.Fatal(err)
	}
	for _, change := range []func(*Config){
		func(c *Config) { c.Implementation = 0x1a },
		func(c *Config) { c.AID = "" },
		func(c *Config) { c.Channel = 20 },
		func(c *Config) { c.Level = 0 },
		func(c *Config) { c.Level = 0x13 },
		func(c *Config) { c.Level = CDecryption },
		func(c *Config) { c.Keys.Keys = c.Keys.Keys[:2] },
		func(c *Config) { c.Keys.Keys[0], _ = keyset.NewKey(1, keyset.DES, make([]byte, 24)) },
	} {
		c := config(t, v)
		change(&c)
		if _, err := New(LegacyOptIn, c); !errors.Is(err, ErrConfig) {
			t.Fatal("accepted invalid option", err)
		}
	}
	for _, v := range vectors {
		for _, at := range []int{10, 11, 12, 14, 20, 27} {
			s := begin(t, config(t, v))
			b := hexBytes(v.update)
			b[at] ^= 1
			if cmd, err := s.ExternalAuthenticate(apdu.Response{SW: 0x9000, Data: b}); err == nil || len(cmd.Data) != 0 {
				t.Fatalf("accepted modified byte %d", at)
			}
			if _, err := s.InitializeUpdate(nil); !errors.Is(err, ErrState) {
				t.Fatal(err)
			}
		}
	}
	c := config(t, v)
	c.AID = "wrong"
	s := begin(t, c)
	if _, err := s.ExternalAuthenticate(apdu.Response{SW: 0x9000, Data: hexBytes(v.update)}); !errors.Is(err, ErrAuthentication) {
		t.Fatal(err)
	}
}

func TestLevels(t *testing.T) {
	v := vectors[0]
	for _, level := range []SecurityLevel{AuthenticationOnly, CMAC, CMAC | CDecryption} {
		c := config(t, v)
		c.Level = level
		c.FirstAvailable = true
		c.AllowPlaintext = level == AuthenticationOnly
		c.Channel = 4
		s, err := New(LegacyOptIn, c)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Zero()
		u, err := s.InitializeUpdate(host)
		if err != nil || u.P1 != 0 || u.CLA != 0xc0 {
			t.Fatal(err)
		}
		a, err := s.ExternalAuthenticate(apdu.Response{SW: 0x9000, Data: hexBytes(v.update)})
		if err != nil || a.CLA != 0xe0 || a.P1 != byte(level) || len(a.Data) != 16 {
			t.Fatal(err)
		}
		if err = s.Confirm(apdu.Response{SW: 0x9000}); err != nil {
			t.Fatal(err)
		}
		payload := testutil.Sequence(s.MaxCommandData())
		if _, err = s.Wrap(apdu.Command{CLA: 0x80, Data: append(payload, 0)}); !errors.Is(err, apdu.ErrLength) {
			t.Fatal(err)
		}
		w, err := s.Wrap(apdu.Command{CLA: 0x80, Data: payload})
		if err != nil || len(w.Data) > 255 {
			t.Fatal(err)
		}
		if level == 0 && (w.CLA != 0xc0 || !bytes.Equal(w.Data, payload)) {
			t.Fatal("unexpected protection")
		}
		if level == CMAC && (w.CLA != 0xe0 || !bytes.Equal(w.Data[:247], payload)) {
			t.Fatal("expected C-MAC alone")
		}
	}
}

func FuzzInitializeUpdate(f *testing.F) {
	for i, v := range vectors {
		f.Add(uint8(i), hexBytes(v.update))
	}
	f.Add(byte(0), []byte{})
	f.Fuzz(func(t *testing.T, index uint8, b []byte) {
		v := vectors[int(index)%len(vectors)]
		s := begin(t, config(t, v))
		a, err := s.ExternalAuthenticate(apdu.Response{SW: 0x9000, Data: b})
		if err != nil {
			if len(a.Data) != 0 {
				t.Fatal("returned cryptogram on authentication failure")
			}
			if _, err = s.Wrap(apdu.Command{}); !errors.Is(err, ErrState) {
				t.Fatal("continued after failed authentication")
			}
			return
		}
		u, err := ParseInitializeUpdate(b)
		if err != nil || u.Version != 0x2f || a.INS != 0x82 || len(a.Data) != 16 {
			t.Fatal("unexpected authentication result")
		}
		// E.1.1 leaves i=15 challenge generation unspecified. A valid
		// i=55 challenge is also valid under i=15. Match the transcript
		// by sequence and challenge, independent of diversification data.
		for _, known := range vectors {
			ref := hexBytes(known.update)
			if bytes.Equal(b[12:20], ref[12:20]) {
				if v.impl == I55 && known.impl != I55 || !bytes.Equal(b[20:], ref[20:]) ||
					!bytes.Equal(wire(t, a), hexBytes(known.auth)) {
					t.Fatal("transcript mismatch")
				}
			}
		}
	})
}

// GPCS v2.3.1 §§E.1.2, E.4.1 and E.5.1.6. The card owns rollover
// policy. Zero is valid after provisioning, and support above 32767
// is optional. The host uses both bytes without a signed conversion.
func TestSequenceBoundaries(t *testing.T) {
	key := testutil.Sequence(16)
	block, err := des.NewTripleDESCipher(append(key, key[:8]...))
	if err != nil {
		t.Fatal(err)
	}
	for _, seq := range []uint16{0, 1, 0x7fff, 0x8000, 0xffff} {
		data := hexBytes(vectors[0].update)
		hi, lo := byte(seq>>8), byte(seq)
		data[12], data[13] = hi, lo
		u, err := ParseInitializeUpdate(data)
		if err != nil || u.Sequence != seq {
			t.Fatal(seq, err)
		}
		want := make([]byte, 16)
		copy(want, []byte{1, 0x82, hi, lo})
		cipher.NewCBCEncrypter(block, make([]byte, 8)).CryptBlocks(want, want)
		got, err := derive(key, u.Sequence, 0x0182)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatal("S-ENC sequence", seq, err)
		}
		clear(got)
		clear(want)
	}
}

func TestSessionKeyErasure(t *testing.T) {
	v := vectors[1]
	cfg := config(t, v)
	defer cfg.Keys.Zero()
	e := engine{version: cfg.Keys.Version, impl: v.impl, level: cfg.Level, aid: cfg.AID}
	for i, k := range cfg.Keys.Keys {
		e.keys[i] = k.Bytes()
	}
	static := e.keys
	if _, err := e.Authenticate(host, hexBytes(v.update)); err != nil {
		t.Fatal(err)
	}
	derived := [][]byte{e.enc, e.mac, e.dek}
	e.Zero()
	for i, raw := range append(derived, static[:]...) {
		if len(raw) != 16 || !bytes.Equal(raw, make([]byte, 16)) {
			t.Fatalf("key %d retained", i)
		}
	}
}
