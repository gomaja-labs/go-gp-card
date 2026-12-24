package scp03

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"testing"

	"github.com/gomaja-labs/go-gp-card/internal/sm"
	"github.com/gomaja-labs/go-gp-card/internal/testutil"
	"github.com/gomaja-labs/go-uicc/aid"
	"github.com/gomaja-labs/go-uicc/apdu"
)

func sampleCommand() apdu.Command {
	return apdu.Command{CLA: 0x80, INS: 0xe2, P1: 0x90, P2: 1, Data: testutil.Sequence(3), Le: 256}
}

func TestLevels(t *testing.T) {
	v := vectors[0]
	for _, tt := range []struct {
		level                   SecurityLevel
		auth, command, response string
	}{
		{0, "8482000010b69f5b9d6c4d77df40ec68bfc03baace", "80e290010300010200", "0001026283"},
		{1, "8482010010b69f5b9d6c4d77df6481c33c730c4818", "84e290010b000102ba300814acca97b800", "0001026283"},
		{3, "8482030010b69f5b9d6c4d77df85f9a66c7399b82d", "84e29001182bc935736d19913ae143e71c782ea23b91917fb4b9a31b0f00", "0001026283"},
		{17, "8482110010b69f5b9d6c4d77dfd9a98e5c6c05a593", "84e290010b000102a1ac599b8a9d069900", "000102abe6f3c3589fb50c6283"},
		{19, "8482130010b69f5b9d6c4d77df0fa23f71d7f10e16", "84e29001182bc935736d19913ae143e71c782ea23b4ac0dc034a8148cc00", "00010219da1c33cf09eb376283"},
		{51, "8482330010b69f5b9d6c4d77df0eaf1e2b58e94a93", "84e29001182bc935736d19913ae143e71c782ea23b05e106a8436d237600", "7bf6f2dd8fc27c16c8d381b205cd45b128bec2f57ba369ed6283"},
	} {
		c := config(t, v)
		c.Level = tt.level
		c.AllowPlaintext = c.Level == 0
		s := start(t, v, c)
		a, err := s.ExternalAuthenticate(initResponse(v))
		if err != nil || !bytes.Equal(wire(t, a), hexBytes(tt.auth)) {
			t.Fatalf("level %02x authentication: %v", tt.level, err)
		}
		if err = s.Confirm(apdu.Response{SW: 0x9000}); err != nil {
			t.Fatal(err)
		}
		cmd, err := s.Wrap(sampleCommand())
		if err != nil || !bytes.Equal(wire(t, cmd), hexBytes(tt.command)) {
			t.Fatalf("level %02x command = %x, %v", tt.level, wire(t, cmd), err)
		}
		r, err := apdu.ParseResponse(hexBytes(tt.response))
		if err != nil {
			t.Fatal(err)
		}
		p, err := s.Unwrap(r)
		if err != nil || p.SW != 0x6283 || !bytes.Equal(p.Data, []byte{0, 1, 2}) {
			t.Fatalf("level %02x response = %+v, %v", tt.level, p, err)
		}
	}
}

func TestAuthenticatedMalformedData(t *testing.T) {
	// Independently tagged replies with a partial block or invalid padding.
	for _, raw := range []string{
		"613d0e8f0f936287b66283",
		"5c61df2d63ea2e51cad7724c77d167b5ec91bc5e508e9d066283",
		"5fc612ea7a36e4c35a17569bfc5abe767a5f9fafe918634a6283",
		"5c61df2d63ea2e51cad7724c77d167b5e67028a933e9d78fd97cf05fc146f417b103df297de48b6f6283",
		"3a8e5d41fa3169a07312d0b2850cd297ed0282c39e40dd826283",
	} {
		s := active(t, vectors[0])
		if _, err := s.Wrap(sampleCommand()); err != nil {
			t.Fatal(err)
		}
		r, err := apdu.ParseResponse(hexBytes(raw))
		if err != nil {
			t.Fatal(err)
		}
		if p, err := s.Unwrap(r); !errors.Is(err, ErrResponse) || len(p.Data) != 0 {
			t.Fatal("malformed response accepted", err)
		}
	}
}

func TestStatusOnly(t *testing.T) {
	for _, sw := range []apdu.StatusWord{0x9000, 0x6200, 0x63c1, 0x6985, 0x6a80, 0x91ff, 0x9200} {
		s := active(t, vectors[0])
		if _, err := s.Wrap(sampleCommand()); err != nil {
			t.Fatal(err)
		}
		p, err := s.Unwrap(apdu.Response{SW: sw})
		if sw == 0x9000 || sw == 0x91ff || sw == 0x9200 || sw.SW1() == 0x62 || sw.SW1() == 0x63 {
			if !errors.Is(err, ErrAuthentication) {
				t.Errorf("missing R-MAC for %v, %v", sw, err)
			}
		} else if err != nil || p.SW != sw || len(p.Data) != 0 {
			t.Fatal(err)
		}
	}
}

func TestCapabilitiesAndOptions(t *testing.T) {
	v := vectors[0]
	for _, change := range []func(*Config){
		func(c *Config) { c.Mode = 12 },
		func(c *Config) { c.Level = 0 },
		func(c *Config) { c.Level = CDecryption },
		func(c *Config) { c.Level = CMAC | RMAC | REncryption },
		func(c *Config) { c.Channel = 20 },
		func(c *Config) { c.Channel = -1 },
		func(c *Config) { c.AID = "bad" },
		func(c *Config) { c.Keys.Version = 0 },
		func(c *Config) { c.Keys.Keys = c.Keys.Keys[:2] },
		func(c *Config) { c.Keys.Keys[1] = c.Keys.Keys[0] },
		func(c *Config) { c.Keys.Keys[0].Zero() },
		func(c *Config) { c.Keys.Keys[2] = config(t, vectors[1]).Keys.Keys[2] },
	} {
		c := config(t, v)
		change(&c)
		if _, err := New(c); !errors.Is(err, ErrConfig) {
			t.Fatal("accepted invalid option", err)
		}
	}
	for _, i := range []byte{0, 0x20, 0x40, 0x61, 0x62, 0x64, 0x68, 0x80} {
		s := start(t, v, config(t, v))
		r := initResponse(v)
		r.Data[12] = i
		if _, err := s.ExternalAuthenticate(r); err == nil {
			t.Fatalf("accepted i=%02x", i)
		}
	}
	v = vectors[1]
	for _, a := range []string{"", "wrong"} {
		c := config(t, v)
		c.AID = aid.AID(a)
		s := start(t, v, c)
		if _, err := s.ExternalAuthenticate(initResponse(v)); err == nil {
			t.Fatal("pseudo-random challenge accepted for wrong AID")
		}
	}
	c := config(t, v)
	c.FirstAvailable = true
	c.Channel = 19
	s, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Zero()
	challengeCmd, err := s.InitializeUpdate(nil)
	if err != nil || challengeCmd.P1 != 0 || challengeCmd.CLA != 0xcf || len(challengeCmd.Data) != 8 {
		t.Fatal(err)
	}
	if _, err = s.ExternalAuthenticate(apdu.Response{SW: 0x6a88}); err == nil {
		t.Fatal("card status ignored")
	}
	if fmt.Sprintf("%v %#v", s, s) != "[REDACTED] [REDACTED]" {
		t.Fatal("session format")
	}
}

func TestCommandSizeAndChannels(t *testing.T) {
	for _, v := range vectors {
		for _, ch := range []int{0, 3, 4, 19} {
			c := config(t, v)
			c.Channel = ch
			s, err := New(c)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Zero()
			maxData := 239
			if v.mode == S16 {
				maxData = 223
			}
			if s.MaxCommandData() != maxData {
				t.Fatal("wrong chunk budget")
			}
			if _, err = s.InitializeUpdate(challenge(v)); err != nil {
				t.Fatal(err)
			}
			auth, err := s.ExternalAuthenticate(initResponse(v))
			if err != nil {
				t.Fatal(err)
			}
			cla := byte(0x84 + ch)
			if ch >= 4 {
				cla = byte(0xe0 + ch - 4)
			}
			if auth.CLA != cla || !bytes.Equal(wire(t, auth)[1:], hexBytes(v.auth)[1:]) {
				t.Fatal("channel affected MAC")
			}
			if err = s.Confirm(apdu.Response{SW: 0x9000}); err != nil {
				t.Fatal(err)
			}
			cmd := sampleCommand()
			cmd.Data = make([]byte, maxData+1)
			if _, err = s.Wrap(cmd); !errors.Is(err, apdu.ErrLength) {
				t.Fatal(err)
			}
			cmd.Data = cmd.Data[1:]
			protected, err := s.Wrap(cmd)
			if err != nil || protected.CLA != cla || len(protected.Data) > 255 || protected.Extended {
				t.Fatal(err)
			}
		}
	}
	e := engine{level: full, counter: math.MaxUint64}
	if _, err := e.Protect(sampleCommand()); !errors.Is(err, ErrState) {
		t.Fatal("counter wrapped")
	}
}

func TestInactiveSession(t *testing.T) {
	var s Session
	s.Zero()
	if _, err := s.InitializeUpdate(nil); !errors.Is(err, ErrState) {
		t.Fatal(err)
	}
	if _, err := s.ExternalAuthenticate(apdu.Response{}); !errors.Is(err, ErrState) {
		t.Fatal(err)
	}
	if err := s.Confirm(apdu.Response{}); !errors.Is(err, ErrState) {
		t.Fatal(err)
	}
	if _, err := s.Wrap(apdu.Command{}); !errors.Is(err, ErrState) {
		t.Fatal(err)
	}
	if _, err := s.Unwrap(apdu.Response{}); !errors.Is(err, ErrState) {
		t.Fatal(err)
	}
	if _, err := s.DEK(); !errors.Is(err, ErrState) {
		t.Fatal(err)
	}
	if s.MaxCommandData() != 0 {
		t.Fatal("inactive session size")
	}
}

func TestStaticKeysReleased(t *testing.T) {
	v := vectors[0]
	cfg := config(t, v)
	defer cfg.Keys.Zero()
	e := engine{version: cfg.Keys.Version, mode: v.mode, level: full}
	defer e.Zero()
	for i, k := range cfg.Keys.Keys {
		e.keys[i] = k.Bytes()
	}
	copies := e.keys
	if _, err := e.Authenticate(challenge(v), initResponse(v).Data); err != nil {
		t.Fatal(err)
	}
	for i := range 2 {
		if e.keys[i] != nil || !bytes.Equal(copies[i], make([]byte, v.size)) {
			t.Errorf("static key %d was not cleared and released", i+1)
		}
	}
}

// Amendment D review v1.1.2.6 §6.2.2.1 increments the three-byte
// sequence before computing the challenge, even on the first update.
func TestPseudoRandomSequence(t *testing.T) {
	for _, v := range []vector{vectors[1], vectors[2]} {
		data := hexBytes(v.update)
		seq := data[len(data)-3:]
		clear(seq)
		if _, err := ParseInitializeUpdate(data); !errors.Is(err, ErrResponse) {
			t.Errorf("S%d zero sequence: %v", v.mode, err)
		}
		seq[2] = 1
		if u, err := ParseInitializeUpdate(data); err != nil || !bytes.Equal(u.Sequence, seq) {
			t.Fatal("first sequence", err)
		}
	}
}

func TestResponseErrorErasesKeys(t *testing.T) {
	v := vectors[2]
	cfg := config(t, v)
	defer cfg.Keys.Zero()
	e := engine{version: cfg.Keys.Version, mode: v.mode, level: full, aid: cfg.AID}
	for i, k := range cfg.Keys.Keys {
		e.keys[i] = k.Bytes()
	}
	s := Session{ch: sm.New(&e, 0, byte(e.version), int(e.mode), 16, byte(full))}
	defer s.Zero()
	if _, err := s.InitializeUpdate(challenge(v)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ExternalAuthenticate(initResponse(v)); err != nil {
		t.Fatal(err)
	}
	if err := s.Confirm(apdu.Response{SW: 0x9000}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Wrap(sampleCommand()); err != nil {
		t.Fatal(err)
	}
	owned := [][]byte{e.enc, e.mac, e.rmac, e.keys[2]}
	if _, err := s.Unwrap(apdu.Response{SW: 0x9000}); !errors.Is(err, ErrAuthentication) {
		t.Fatal(err)
	}
	for i, k := range owned {
		if len(k) != v.size || !bytes.Equal(k, make([]byte, v.size)) {
			t.Fatalf("key %d retained", i)
		}
	}
	if e.chain != [16]byte{} || e.counter != 0 {
		t.Fatal("session state retained")
	}
}
