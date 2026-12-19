package sm

import (
	"bytes"
	"errors"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/gomaja-labs/go-gp-card/keyset"
	"github.com/gomaja-labs/go-uicc/apdu"
)

type testEngine struct {
	t     *testing.T
	wiped bool
	bad   bool
}

func (e *testEngine) Authenticate(host, data []byte) (apdu.Command, error) {
	if !bytes.Equal(host, make([]byte, 8)) || !bytes.Equal(data, []byte{1}) {
		e.t.Fatal("host challenge mutated or response lost")
	}
	return apdu.Command{CLA: 0x84, INS: 0x82}, nil
}

func (e *testEngine) Protect(c apdu.Command) (apdu.Command, error) {
	if c.CLA != 0x90 {
		e.t.Fatalf("unexpected normalized CLA %X", c.CLA)
	}
	if e.bad {
		return apdu.Command{}, ErrAuthentication
	}
	c.CLA |= 4
	return c, nil
}

func (e *testEngine) Verify(r apdu.Response) (apdu.Response, error) {
	if e.bad {
		return apdu.Response{}, ErrAuthentication
	}
	return r, nil
}
func (e *testEngine) DEK() (keyset.DEK, error) { return keyset.DEK{Version: 1}, nil }
func (e *testEngine) Zero()                    { e.wiped = true }

var ok = apdu.Response{SW: 0x9000}
var initOK = apdu.Response{SW: 0x9000, Data: []byte{1}}

func ready(t *testing.T, ch int) (*Channel, *testEngine) {
	t.Helper()
	e := &testEngine{t: t}
	s := New(e, ch, 0x32, 8, 16, 3)
	if _, err := s.Wrap(apdu.Command{}); !errors.Is(err, ErrState) {
		t.Fatal(err)
	}
	if _, err := s.DEK(); !errors.Is(err, ErrState) {
		t.Fatal(err)
	}
	if _, err := s.InitializeUpdate([]byte{1}); !errors.Is(err, ErrChallenge) {
		t.Fatal(err)
	}
	b := make([]byte, 8)
	c, err := s.InitializeUpdate(b)
	if err != nil || c.INS != 0x50 || c.P1 != 0x32 || c.P2 != 0 || c.Le != 256 || apdu.Channel(c.CLA) != ch {
		t.Fatalf("%+v %v", c, err)
	}
	b[0] = 1
	if c.Data[0] != 0 {
		t.Fatal("aliased host challenge")
	}
	c.Data[1] = 2
	if _, err = s.InitializeUpdate(nil); !errors.Is(err, ErrState) {
		t.Fatal(err)
	}
	a, err := s.ExternalAuthenticate(initOK)
	if err != nil || a.INS != 0x82 || apdu.Channel(a.CLA) != ch {
		t.Fatalf("%+v %v", a, err)
	}
	if _, err = s.ExternalAuthenticate(initOK); !errors.Is(err, ErrState) {
		t.Fatal(err)
	}
	if err = s.Confirm(ok); err != nil {
		t.Fatal(err)
	}
	if err = s.Confirm(ok); !errors.Is(err, ErrState) {
		t.Fatal(err)
	}
	if d, err := s.DEK(); err != nil || d.Version != 1 {
		t.Fatal(err)
	}
	return s, e
}

func TestChannelNumbers(t *testing.T) {
	for ch := range 20 {
		s, e := ready(t, ch)
		if s.MaxCommandData() != 239 {
			t.Fatal("max size")
		}
		bad := []apdu.Command{{CLA: 0x84}, {CLA: 0xe0}, {CLA: 0xa0}, {CLA: 0x88}, {CLA: 0x90, Le: 257}, {CLA: 0x90, Le: -1}, {CLA: 0x90, Extended: true}, {CLA: 0x90, Data: make([]byte, 240)}}
		if ch != 1 {
			bad = append(bad, apdu.Command{CLA: 0x91})
		}
		for _, c := range bad {
			if _, err := s.Wrap(c); err == nil {
				t.Fatalf("channel %d accepted %+v", ch, c)
			}
		}
		c, err := (apdu.Command{CLA: 0x90, Data: []byte{3}}).WithChannel(ch)
		if err != nil {
			t.Fatal(err)
		}
		enc, err := s.Wrap(c)
		want := byte(0x94 + ch)
		if ch >= 4 {
			want = byte(0xf0 + ch - 4)
		}
		if err != nil || enc.CLA != want {
			t.Fatalf("channel %d got %02X, want %02X (%v)", ch, enc.CLA, want, err)
		}
		c.Data[0] = 2
		if enc.Data[0] != 3 {
			t.Fatal("aliased command")
		}
		if _, err = s.Wrap(c); !errors.Is(err, ErrState) {
			t.Fatal(err)
		}
		if _, err = s.DEK(); !errors.Is(err, ErrState) {
			t.Fatal(err)
		}
		r := apdu.Response{SW: 0x9000, Data: []byte{4}}
		dec, err := s.Unwrap(r)
		if err != nil || dec.SW != 0x9000 {
			t.Fatal(err)
		}
		r.Data[0] = 2
		if dec.Data[0] != 4 {
			t.Fatal("aliased response")
		}
		if _, err = s.Unwrap(ok); !errors.Is(err, ErrState) {
			t.Fatal(err)
		}
		s.Zero()
		s.Zero()
		if !e.wiped {
			t.Fatal("keys retained")
		}
		if _, err = s.InitializeUpdate(nil); !errors.Is(err, ErrState) {
			t.Fatal(err)
		}
	}
}

func TestChannelErrorsClose(t *testing.T) {
	for _, r := range []apdu.Response{{SW: 0x6982}, {SW: 0x9101}, {SW: 0x9000, Data: []byte{0}}} {
		e := &testEngine{t: t}
		s := New(e, 0, 1, 8, 16, 3)
		if _, err := s.InitializeUpdate(make([]byte, 8)); err != nil {
			t.Fatal(err)
		}
		if _, err := s.ExternalAuthenticate(initOK); err != nil {
			t.Fatal(err)
		}
		if err := s.Confirm(r); err == nil || !e.wiped {
			t.Fatal("accepted failed authentication")
		}
	}
	for which := range 3 {
		s, e := ready(t, 0)
		e.bad = which == 0
		_, err := s.Wrap(apdu.Command{CLA: 0x90})
		if which != 0 {
			if err != nil {
				t.Fatal(err)
			}
			e.bad = which == 1
			r := ok
			if which == 2 {
				r.Data = make([]byte, 257)
			}
			_, err = s.Unwrap(r)
		}
		if err == nil || !e.wiped {
			t.Fatal("session still usable")
		}
	}
}

func TestPendingInitializeUpdate(t *testing.T) {
	e := &testEngine{t: t}
	s := New(e, 0, 1, 8, 16, 3)
	defer s.Zero()
	if _, err := s.InitializeUpdate(make([]byte, 8)); err != nil {
		t.Fatal(err)
	}
	for _, sw := range []apdu.StatusWord{0x6100, 0x6101} {
		cmd, err := s.ExternalAuthenticate(apdu.Response{SW: sw, Data: []byte{5}})
		var status *apdu.StatusError
		if !errors.As(err, &status) || status.SW != sw || cmd.INS != 0 || e.wiped {
			t.Fatalf("SW=%v, command=%+v, err=%v, wiped=%t", sw, cmd, err, e.wiped)
		}
		if err := s.Confirm(ok); !errors.Is(err, ErrState) {
			t.Fatal("confirmation accepted before complete update", err)
		}
	}
	if _, err := s.ExternalAuthenticate(initOK); err != nil {
		t.Fatal(err)
	}
	if err := s.Confirm(ok); err != nil {
		t.Fatal(err)
	}
}

func TestSerializedExchange(t *testing.T) {
	s, _ := ready(t, 0)
	defer s.Zero()
	var n atomic.Int32
	var wg sync.WaitGroup
	for range 24 {
		wg.Go(func() {
			_, err := s.Wrap(apdu.Command{CLA: 0x90})
			if err == nil {
				n.Add(1)
			} else if !errors.Is(err, ErrState) {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if n.Load() != 1 {
		t.Fatal("more than one command in flight")
	}
}

func TestPads(t *testing.T) {
	for _, size := range []int{8, 16} {
		for n := range 256 {
			b := bytes.Repeat([]byte{0x42}, n)
			p := Pad(b, size)
			if len(p)%size != 0 || len(p) <= n || len(p) > n+size || p[n] != 0x80 || !bytes.Equal(b, p[:n]) || !bytes.Equal(p[n+1:], make([]byte, len(p)-1-n)) {
				t.Fatalf("padding %d at %d", size, n)
			}
		}
	}
}

func TestUnwrapNeedsCompleteResponse(t *testing.T) {
	for _, sw := range []apdu.StatusWord{0x6100, 0x61ff} {
		s, e := ready(t, 0)
		if _, err := s.Wrap(apdu.Command{CLA: 0x90}); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Unwrap(apdu.Response{SW: sw}); !errors.Is(err, ErrResponse) || !e.wiped {
			t.Fatal(sw, err)
		}
	}
}
