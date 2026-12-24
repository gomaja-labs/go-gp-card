package sm

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gomaja-labs/go-uicc/apdu"
	"github.com/gomaja-labs/go-uicc/card"
	"github.com/gomaja-labs/go-uicc/sim"
)

type openTransport func(context.Context, apdu.Command) (apdu.Response, error)

func (fn openTransport) Transmit(ctx context.Context, c apdu.Command) (apdu.Response, error) {
	return fn(ctx, c)
}

type openEngine struct{ testEngine }

func (e *openEngine) Authenticate(host, data []byte) (apdu.Command, error) {
	if len(host) != 8 || !bytes.Equal(data, initOK.Data) {
		return apdu.Command{}, ErrAuthentication
	}
	return apdu.Command{CLA: 0x84, INS: 0x82, Data: make([]byte, 16)}, nil
}

func TestOpenFailures(t *testing.T) {
	failure := errors.New("transport unavailable")
	for _, tc := range []struct {
		name               string
		at                 int
		reply              apdu.Response
		transportErr, want error
	}{
		{"update transport", 1, apdu.Response{}, failure, failure},
		{"update status", 1, apdu.Response{SW: 0x6a88}, nil, nil},
		{"invalid proof", 1, apdu.Response{SW: 0x9000}, nil, ErrAuthentication},
		{"authentication transport", 2, apdu.Response{}, failure, failure},
		{"authentication status", 2, apdu.Response{SW: 0x6982}, nil, nil},
		{"authentication data", 2, initOK, nil, ErrResponse},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := new(openEngine)
			s := New(e, 0, 1, 8, 16, 3)
			calls := 0
			tx := openTransport(func(_ context.Context, c apdu.Command) (apdu.Response, error) {
				calls++
				if calls > tc.at {
					t.Fatalf("unexpected command %02x", c.INS)
				}
				if calls == tc.at {
					return tc.reply, tc.transportErr
				}
				return initOK, nil
			})
			err := s.Open(t.Context(), tx)
			if calls != tc.at || !e.wiped {
				t.Fatalf("calls=%d, wiped=%t, err=%v", calls, e.wiped, err)
			}
			if tc.want != nil {
				if !errors.Is(err, tc.want) {
					t.Fatalf("got %v, want %v", err, tc.want)
				}
			} else {
				var status *apdu.StatusError
				if !errors.As(err, &status) || status.SW != tc.reply.SW {
					t.Fatal("lost status", err)
				}
			}
			if err := s.Open(t.Context(), tx); !errors.Is(err, ErrState) {
				t.Fatal("reused failed handshake", err)
			}
		})
	}
}

func TestOpenCancellation(t *testing.T) {
	for _, ins := range []byte{0x50, 0x82} {
		e := new(openEngine)
		s := New(e, 1, 1, 8, 16, 3)
		if err := s.Open(t.Context(), nil); !errors.Is(err, ErrConfig) {
			t.Fatal(err)
		}
		tx := openTransport(func(ctx context.Context, c apdu.Command) (apdu.Response, error) {
			if c.INS != ins {
				return initOK, nil
			}
			// A concurrent caller cannot supply a response on this channel.
			if _, err := s.ExternalAuthenticate(initOK); !errors.Is(err, ErrState) {
				t.Fatal("accepted out-of-band update", err)
			}
			if err := s.Confirm(ok); !errors.Is(err, ErrState) {
				t.Fatal("accepted out-of-band confirmation", err)
			}
			if _, err := s.InitializeUpdate(nil); !errors.Is(err, ErrState) {
				t.Fatal("accepted second handshake", err)
			}
			go s.Zero()
			select {
			case <-ctx.Done():
				return ok, nil
			case <-time.After(5 * time.Second):
				t.Fatal("Zero did not cancel transport")
				return apdu.Response{}, ctx.Err()
			}
		})
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if err := s.Open(ctx, tx); !errors.Is(err, context.Canceled) || e.wiped {
			t.Fatal("canceled before send", err)
		}
		if err := s.Open(t.Context(), tx); !errors.Is(err, context.Canceled) || !e.wiped {
			t.Fatal("canceled during send", err)
		}
	}
	var s *Channel
	if err := s.Open(t.Context(), nil); !errors.Is(err, ErrState) {
		t.Fatal(err)
	}
}

func TestOpenReservationTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := new(openEngine)
		s := New(e, 0, 1, 8, 16, 3)
		session := card.NewSession(sim.New(), card.Options{})
		err := session.Reserve(t.Context(), func(card.Transmitter) error {
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			return s.Open(ctx, session)
		})
		if !errors.Is(err, context.DeadlineExceeded) || s.stage != initial || e.wiped || s.host != nil {
			t.Fatalf("wait consumed handshake: stage=%d wiped=%t err=%v", s.stage, e.wiped, err)
		}
		s.Zero()
	})
}

func TestTransportPanicClosesSession(t *testing.T) {
	for _, opening := range []bool{true, false} {
		tx := openTransport(func(context.Context, apdu.Command) (apdu.Response, error) {
			panic("transport")
		})
		var s *Channel
		var e *testEngine
		func() {
			defer func() {
				if recover() != "transport" {
					t.Fatal("lost transport panic")
				}
			}()
			if opening {
				engine := new(openEngine)
				e = &engine.testEngine
				s = New(engine, 0, 1, 8, 16, 3)
				_ = s.Open(t.Context(), tx)
			} else {
				s, e = ready(t, 0)
				_, _ = s.Transmit(t.Context(), tx, apdu.Command{CLA: 0x90, Data: make([]byte, 8)}, 0)
			}
		}()
		if !e.wiped || s.engine != nil || s.host != nil || s.cancel != nil || s.stage != closed {
			t.Errorf("opening=%t, wiped=%t, stage=%d", opening, e.wiped, s.stage)
		}
	}
}

func TestReservationRechecksStage(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, _ := ready(t, 0)
		session := card.NewSession(sim.New(), card.Options{})
		done := make(chan error, 1)
		c := apdu.Command{CLA: 0x90, Data: make([]byte, 8)}
		err := session.Reserve(t.Context(), func(card.Transmitter) error {
			go func() {
				_, err := s.Transmit(t.Context(), session, c, 0)
				done <- err
			}()
			synctest.Wait()
			// A manual exchange can take the channel while the card is busy.
			_, err := s.Wrap(c)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := <-done; !errors.Is(err, ErrState) {
			t.Fatal("pending command overwritten", err)
		}
		if _, err := s.Unwrap(ok); err != nil {
			t.Fatal(err)
		}
		s.Zero()
	})
}

// Zero may cancel an exchange without waiting on the card's reservation.
// Its eventual reply must not reopen the channel or retain the card.
func TestZeroDuringTransmit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, e := ready(t, 0)
		first := true
		tx := card.NewSession(openTransport(func(ctx context.Context, _ apdu.Command) (apdu.Response, error) {
			if first {
				first = false
				<-ctx.Done()
			}
			return ok, nil
		}), card.Options{})
		c := apdu.Command{CLA: 0x90, INS: 0xe8, Data: make([]byte, 8)}
		done := make(chan error, 1)
		go func() { _, err := s.Transmit(t.Context(), tx, c, 0); done <- err }()
		synctest.Wait()
		if first {
			t.Fatal("transport was not reached")
		}
		if _, err := s.Wrap(c); !errors.Is(err, ErrState) {
			t.Fatal("parallel command", err)
		}
		next := make(chan error, 1)
		go func() { _, err := tx.Transmit(t.Context(), apdu.Status()); next <- err }()
		synctest.Wait()
		select {
		case err := <-next:
			t.Fatal("second command bypassed reservation", err)
		default:
		}
		s.Zero()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatal("cancel", err)
		}
		if err := <-next; err != nil {
			t.Fatal("reservation release", err)
		}
		if _, err := s.Wrap(c); !errors.Is(err, ErrState) || !e.wiped {
			t.Fatal("channel still active", err)
		}
	})
}
