package scp03

import (
	"bytes"
	"crypto/aes"
	"errors"
	"fmt"
	"testing"

	"github.com/gomaja-labs/go-gp-card/internal/testutil"
	"github.com/gomaja-labs/go-gp-card/keyset"
	"github.com/gomaja-labs/go-uicc/aid"
	"github.com/gomaja-labs/go-uicc/apdu"
)

var hexBytes = testutil.Hex
var application = aid.AID(hexBytes("a000000151000000"))

const full = CMAC | CDecryption | RMAC | REncryption

type exchange struct{ command, response string }
type vector struct {
	size           int
	mode           Mode
	enc, mac, rmac string
	update, auth   string
	steps          [3]exchange
}

// Independent AES, CMAC and CBC known answers using synthetic test keys.
// Each group covers a complete exchange, retaining the full C-MAC chain.
var vectors = []vector{
	{16, S8,
		"49d8f3e306135328d26194f74e84018e", "0e0d565e6611c33fe455a28b7a34f64f", "a259b0f53fba0d06d6949b9c88a7bf91",
		"00010203040506070809320360b0b1b2b3b4b5b6b77aacc150129b1af5", "8482330010b69f5b9d6c4d77df0eaf1e2b58e94a93",
		[3]exchange{
			{"84ca00e00859537fc9899891fd00", "7bf6f2dd8fc27c16c8d381b205cd45b176894ed3ecc2bf8a9000"},
			{"84e2900128aa45683d02e61386f267535c0222554fdad42a132941ccfd1a52f518f364e6a89b75999907dc287200", "c09d364806a20ed0f0fa424a4237621272b5e9c60390bd21830f624773c7c2d8c6fd4e8d27cfeb6a6310"},
			{"84e88002184ebd71a5fdf24b93245c31276c899dabd33133b842ce5cfe00", "b42d6cbd16c2716a9000"},
		}},
	{24, S8,
		"9058af029c0e155cd0bcf59f8ff082b0fd6bafcca8a71d06", "40e257b1b44b42f47c0bb0006fadbfce3fd9369d696221e1", "1ec873654c5e99f71c3967ce64151205ee47d8d09f887baa",
		"0001020304050607080932037099552c3fc16e2b6de699d8ed4c37caae000102", "848233001023f449b669647d188d23458edc7435a4",
		[3]exchange{
			{"84ca00e008706ae52404e09e7200", "9580f91a39d0d034488b92e0d54bbf551c207781b67db1e99000"},
			{"84e2900128d8d99323408f62d6cbe053bf3c9ef34f926d0f5813c7ecf3e78c66c52828cc62f9334a66f3467a0d00", "bcadde8cdb25971d4e29705022b437a8d366644d094dbaf984077edf627cb7fe10c0da1a1359109b6310"},
			{"84e8800218c2f0e211363a50007654bf5cdc159933d2b8cf699d442d5f00", "fc6bbe46946e33bf9000"},
		}},
	{32, S16,
		"42e6e7b33074e7512fe4eca31bb9d3aee24295971380a21f80b880b3d9ec17b4", "42745baab742556675bb946cff63a82367a1654b1ff4731d22cdc0dfb51e99c4", "23efa3a9a99d9480b2a7ca917e1c52b12e1d7c69e83ac6169817aec23f83b9e9",
		"0001020304050607080932037167e59bc5f9466e74fd7cc0292e070896cff9cbacb5cfb3dc1560aef75e201377000102", "8482330020266fb6bf378159056f7af7678336aecfb320560d941371b65c1a458e07306b1b",
		[3]exchange{
			{"84ca00e010ecbc40b395151fcb69a2590192e8482400", "892064db9ef9d5953b1df0f266efea3c34482c77881fdf5a9cf3ad6dbd545ee29000"},
			{"84e290013007f06ae477f8f12e0c8f7d20a4eca687fc1749b33f13c32416b4485bae59a220ff42dbc97cbc2d72472d42cdcecb95ad00", "c9c1697ac939e000007d00f1bafd4a7af4beb1646487e34cc08fd07d7a8e8d03a92dbd9d6555274512200f6a46550dbf6310"},
			{"84e8800220ec67c0eff4b717dfd92cffa0a4cdcb79d9582d72d5d563bb2cc33c9d1c128bb000", "b8f400008d154b7a0bdb95fb39af47709000"},
		}},
	{16, S16,
		"28c567f8ae66e193b7eeff52e69233f7", "99dc02f1b32cf5b59c64fecfffd6af4e", "b605e60efa69c7efed1d35ed8f6ed59b",
		"00010203040506070809320361b0b1b2b3b4b5b6b7b8b9babbbcbdbebfa84bf689139c4aabdc4de77904910bc1", "848233002010c8eebfa17ebdc9bc2870fa267ef0cc07888bc1bcd0a55ba862284dabf6d8d8",
		[3]exchange{
			{"84ca00e0103e675d69454b9557f187ef356c83c78900", "9d43ad1512f3987fbf9be015ca9903a99a5f49ca6a122171167a36ddf792ea7e9000"},
			{"84e29001303178cc449163d6e70af82e2ae5e2cbe4d2c3d79cfb8fe93a3f1f2aa6add333514714e2d7c7f15297718e32f7707edc9d00", "d6f91e9498d7848f506f7aaab972a16a42f6b6cca7869fc3d5c34cd205960fe3d924562091cfb7f6098c7a67fc865f786310"},
			{"84e880022083a7e0c0fb549c40336e9d8d23fcbbc3445acf185309ee2df3afacd839f6977300", "81469c6d1c3c4753bfb792bb899db0ec9000"},
		}},
}

func config(t testing.TB, v vector) Config {
	t.Helper()
	var keys []keyset.Key
	for id := 1; id <= 3; id++ {
		k, err := keyset.NewKey(byte(id), keyset.AES, testutil.Sequence(96)[(id-1)*32:(id-1)*32+v.size])
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, k)
	}
	return Config{Keys: keyset.KeySet{Version: 0x32, Keys: keys}, Mode: v.mode, Level: full, AID: application}
}

func challenge(v vector) []byte           { return testutil.Sequence(192)[160 : 160+int(v.mode)] }
func initResponse(v vector) apdu.Response { return apdu.Response{SW: 0x9000, Data: hexBytes(v.update)} }
func wire(t testing.TB, c apdu.Command) []byte {
	t.Helper()
	b, err := c.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func start(t testing.TB, v vector, cfg Config) *Session {
	t.Helper()
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Zero)
	c, err := s.InitializeUpdate(challenge(v))
	if err != nil {
		t.Fatal(err)
	}
	want := append([]byte{0x80, 0x50, 0x32, 0, byte(v.mode)}, challenge(v)...)
	if !bytes.Equal(wire(t, c), append(want, 0)) {
		t.Fatalf("INITIALIZE UPDATE = %x", wire(t, c))
	}
	return s
}
func active(t testing.TB, v vector) *Session {
	t.Helper()
	cfg := config(t, v)
	defer cfg.Keys.Zero()
	s := start(t, v, cfg)
	a, err := s.ExternalAuthenticate(initResponse(v))
	if err != nil || !bytes.Equal(wire(t, a), hexBytes(v.auth)) {
		t.Fatalf("EXTERNAL AUTHENTICATE = %x, %v", wire(t, a), err)
	}
	if err = s.Confirm(apdu.Response{SW: 0x9000}); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestFactoryKeyVersion(t *testing.T) {
	v := vectors[0]
	for _, first := range []bool{false, true} {
		cfg := config(t, v)
		cfg.FirstAvailable = first
		cfg.Keys.Version = 0xff
		s, err := New(cfg)
		cfg.Keys.Zero()
		if err != nil {
			t.Fatalf("factory configuration: %v", err)
		}
		t.Cleanup(s.Zero)
		c, err := s.InitializeUpdate(challenge(v))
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
	s, err := New(cfg)
	cfg.Keys.Zero()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Zero()
	if _, err := s.InitializeUpdate(challenge(v)); err != nil {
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
		t.Run(fmt.Sprintf("AES%d/S%d", v.size*8, v.mode), func(t *testing.T) {
			s := active(t, v)
			d, err := s.DEK()
			if err != nil || d.Mode != keyset.AESChannel || d.Version != 0x32 || !bytes.Equal(d.Key.Bytes(), testutil.Sequence(96)[64:64+v.size]) {
				t.Fatal("incorrect static DEK")
			}
			d.Zero()
			for i, step := range v.steps {
				cmd := []apdu.Command{
					{CLA: 0x80, INS: 0xca, P2: 0xe0, Le: 256},
					{CLA: 0x80, INS: 0xe2, P1: 0x90, P2: 1, Data: testutil.Sequence(16), Le: 256},
					{CLA: 0x80, INS: 0xe8, P1: 0x80, P2: 2, Data: testutil.Sequence(3), Le: 256},
				}[i]
				enc, err := s.Wrap(cmd)
				if err != nil || !bytes.Equal(wire(t, enc), hexBytes(step.command)) {
					t.Fatalf("command %d = %x, %v", i, wire(t, enc), err)
				}
				r, err := apdu.ParseResponse(hexBytes(step.response))
				if err != nil {
					t.Fatal(err)
				}
				dec, err := s.Unwrap(r)
				if err != nil || dec.SW != r.SW || !bytes.Equal(dec.Data, testutil.Sequence([]int{3, 16, 0}[i])) {
					t.Fatalf("response %d = %+v, %v", i, dec, err)
				}
			}
		})
	}
}

func TestDerivation(t *testing.T) {
	for _, v := range vectors {
		ctx := append(bytes.Clone(challenge(v)), hexBytes(v.update)[13:13+v.mode]...)
		for i, want := range []string{v.enc, v.mac, v.rmac} {
			start := 0
			if i > 0 {
				start = 32
			}
			key, err := aes.NewCipher(testutil.Sequence(64)[start : start+v.size])
			if err != nil {
				t.Fatal(err)
			}
			got := derive(key, []byte{4, 6, 7}[i], v.size, ctx)
			if !bytes.Equal(got, hexBytes(want)) {
				t.Fatalf("key %d size %d = %x", i, v.size, got)
			}
		}
	}
}

func TestFailedAuthentication(t *testing.T) {
	for _, v := range vectors {
		for _, at := range []int{10, 11, 12, 13, len(hexBytes(v.update)) - 1} {
			s := start(t, v, config(t, v))
			r := initResponse(v)
			r.Data[at] ^= 0x40
			if c, err := s.ExternalAuthenticate(r); err == nil || len(c.Data) != 0 {
				t.Fatal("accepted modified INITIALIZE UPDATE", at)
			}
			if _, err := s.ExternalAuthenticate(initResponse(v)); !errors.Is(err, ErrState) {
				t.Fatal(err)
			}
		}
		for _, at := range []int{0, int(v.mode), len(hexBytes(v.steps[0].response)) - 1} {
			s := active(t, v)
			if _, err := s.Wrap(apdu.Command{CLA: 0x80, INS: 0xca, P2: 0xe0, Le: 256}); err != nil {
				t.Fatal(err)
			}
			b := hexBytes(v.steps[0].response)
			b[at] ^= 1
			r, err := apdu.ParseResponse(b)
			if err != nil {
				t.Fatal(err)
			}
			if plain, err := s.Unwrap(r); err == nil || len(plain.Data) > 0 {
				t.Fatal("accepted modified response", at)
			}
			if _, err := s.DEK(); !errors.Is(err, ErrState) {
				t.Fatal(err)
			}
		}
	}
}
