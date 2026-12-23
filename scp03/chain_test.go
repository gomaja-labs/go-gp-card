package scp03

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gomaja-labs/go-gp-card/internal/chain"
	"github.com/gomaja-labs/go-gp-card/internal/testutil"
	"github.com/gomaja-labs/go-uicc/apdu"
	"github.com/gomaja-labs/go-uicc/card"
	"github.com/gomaja-labs/go-uicc/sim"
)

type link func(apdu.Command) (apdu.Response, error)

func (fn link) Transmit(_ context.Context, c apdu.Command) (apdu.Response, error) { return fn(c) }

func TestChainedExchange(t *testing.T) {
	s := active(t, vectors[0])
	reply := hexBytes("d0fe7133cd8ec560878f85981ac9439f2b07b9230ae955127b16f77477c909b3377a9becede83b" +
		"3d8e7b9b26cb956a8221973387f90c5ae01d425ab3b268e996772618550270ed84a55e466871d0" +
		"6e8e9969617b090fea249ab7702f64ae0143643c48ef183708c6ab6b799eaa3317507f140ad6c8" +
		"ed6e82ac64cfe498cbef21920be11fb85ed73a3bbdeed2d441d479408094b78a34a6f2cc3a7a48" +
		"080fb506ee08b1f152fa58860f48b35e377b354ec867dc4102ff905d001070f11c36400c232159" +
		"17e1b607d411054c747e10aab4c665b00a65a82619fb86be43251815d6f867531e93c77c86bcbd" +
		"6413fc5b603ba4d1281910889eaadc8f53f3fcd4833569e4ea4083d5d0ea80c516409ec2a49dbd" +
		"fb0b0ec839dc0f0d3366c9875642e36e45e21e932b09b5b7c360ed465dfc42fce47a8df5f14cc3")
	index := 0
	var sent []byte
	tx := link(func(c apdu.Command) (apdu.Response, error) {
		if _, err := s.Wrap(sampleCommand()); !errors.Is(err, ErrState) {
			t.Fatal("interleaved command")
		}
		index++
		if index <= 4 {
			if c.CLA != 0x84 || c.INS != 0xe6 || c.P1&127 != 12 || c.Le != 256 || len(c.Data) != []int{0, 100, 100, 100, 12}[index] {
				t.Fatal(c)
			}
			sent = append(sent, c.Data...)
			if index < 4 {
				if c.P1 != 0x8c {
					t.Fatal("missing continuation")
				}
				return apdu.Response{SW: 0x9000}, nil
			}
			if c.P1 != 12 {
				t.Fatal("missing last")
			}
			return apdu.Response{SW: 0x6138, Data: reply[:256]}, nil
		}
		if index != 5 || c.CLA != 0 || c.INS != 0xc0 || c.Le != 56 {
			t.Fatal(c)
		}
		return apdu.Response{SW: 0x9000, Data: reply[256:]}, nil
	})
	c := apdu.Command{CLA: 0x80, INS: 0xe6, P1: 0x0c, Le: 256, Data: testutil.Sequence(296)}
	r, err := s.Transmit(t.Context(), tx, c, 100)
	sum := sha256.Sum256(sent)
	if err != nil || r.SW != 0x9000 || !bytes.Equal(r.Data, c.Data) || !bytes.Equal(sum[:], hexBytes("c4f82a6bce6362ecc99629f1a5733810d9c9b831cd8667557d318f352cc55417")) {
		t.Fatalf("wrong chained exchange %x %v", sum, err)
	}
}

func TestChainRejected(t *testing.T) {
	s := active(t, vectors[0])
	c := sampleCommand()
	tx := link(func(c apdu.Command) (apdu.Response, error) {
		t.Fatal("unexpected exchange")
		return apdu.Response{}, nil
	})
	if _, err := s.Transmit(t.Context(), tx, c, 23); !errors.Is(err, apdu.ErrLength) {
		t.Fatal(err)
	}
	c.INS = 0xe6
	c.P1 = 0x8c
	if _, err := s.Wrap(c); err == nil {
		t.Fatal("MAC over non-final fragment")
	}
	c.P1 = 0x0c
	c.Data = testutil.Sequence(65534)
	if _, err := s.Transmit(t.Context(), tx, c, 255); !errors.Is(err, apdu.ErrLength) {
		t.Fatal(err)
	}
	c.Data = c.Data[:1024]
	tx = link(func(c apdu.Command) (apdu.Response, error) { return apdu.Response{SW: 0x6a86}, nil })
	if _, err := s.Transmit(t.Context(), tx, c, 255); err == nil {
		t.Fatal("intermediate failure")
	}
	if _, err := s.DEK(); !errors.Is(err, ErrState) {
		t.Fatal("failed chain retained keys")
	}
}

func TestConcurrentClose(t *testing.T) {
	s := active(t, vectors[0])
	started := make(chan struct{})
	done := make(chan struct{})
	tx := link(func(c apdu.Command) (apdu.Response, error) {
		close(started)
		<-done
		return apdu.Response{SW: 0x9000}, nil
	})
	go func() { <-started; s.Zero(); close(done) }()
	if _, err := s.Transmit(t.Context(), tx, sampleCommand(), 255); err == nil {
		t.Fatal("response after close")
	}
}

func TestReservationTimeoutPreservesTranscript(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		v := vectors[0]
		s := active(t, v)
		session := card.NewSession(sim.New(), card.Options{})
		other, err := session.OpenChannel(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		c := apdu.Command{CLA: 0x80, INS: 0xca, P2: 0xe0, Le: 256}
		err = other.Reserve(t.Context(), func(card.Transmitter) error {
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			_, err := s.Transmit(ctx, session, c, 0)
			return err
		})
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal("waiting for card", err)
		}
		tx := link(func(got apdu.Command) (apdu.Response, error) {
			if !bytes.Equal(wire(t, got), hexBytes(v.steps[0].command)) {
				t.Fatalf("first command changed: %x", wire(t, got))
			}
			return apdu.ParseResponse(hexBytes(v.steps[0].response))
		})
		r, err := s.Transmit(t.Context(), tx, c, 0)
		if err != nil || r.SW != 0x9000 || !bytes.Equal(r.Data, []byte{0, 1, 2}) {
			t.Fatalf("first reply %+v, %v", r, err)
		}
	})
}

func TestGetResponseFailureClosesSession(t *testing.T) {
	s := active(t, vectors[0])
	calls := 0
	tx := link(func(c apdu.Command) (apdu.Response, error) {
		calls++
		if calls == 1 {
			return apdu.Response{SW: 0x6110}, nil
		}
		if calls != 2 || !bytes.Equal(wire(t, c), hexBytes("00c0000010")) {
			t.Fatalf("unexpected GET RESPONSE %x", wire(t, c))
		}
		return apdu.Response{SW: 0x6f00}, nil
	})
	r, err := s.Transmit(t.Context(), tx, sampleCommand(), 0)
	var status *apdu.StatusError
	if !errors.Is(err, ErrResponse) || !errors.Is(err, chain.ErrResponse) || !errors.As(err, &status) || status.SW != 0x6f00 || r.SW != 0 {
		t.Fatalf("GET RESPONSE failure: %+v, %v", r, err)
	}
	if _, err := s.DEK(); !errors.Is(err, ErrState) {
		t.Fatal("session survived GET RESPONSE failure", err)
	}
}

func TestCancellationWithCompleteReply(t *testing.T) {
	s := active(t, vectors[0])
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	tx := link(func(apdu.Command) (apdu.Response, error) {
		cancel()
		return apdu.ParseResponse(hexBytes("7bf6f2dd8fc27c16c8d381b205cd45b128bec2f57ba369ed6283"))
	})
	r, err := s.Transmit(ctx, tx, sampleCommand(), 0)
	if err != nil || r.SW != 0x6283 || !bytes.Equal(r.Data, []byte{0, 1, 2}) {
		t.Fatalf("completed reply %+v, %v", r, err)
	}
}
