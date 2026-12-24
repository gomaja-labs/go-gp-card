// Package sm coordinates explicit GlobalPlatform secure channel sessions.
package sm

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"

	"github.com/gomaja-labs/go-gp-card/internal/chain"
	"github.com/gomaja-labs/go-gp-card/keyset"
	"github.com/gomaja-labs/go-uicc/apdu"
	"github.com/gomaja-labs/go-uicc/card"
)

var (
	ErrState          = errors.New("secure channel: unexpected operation")
	ErrChallenge      = errors.New("secure channel: invalid challenge length")
	ErrAuthentication = errors.New("secure channel: authentication failed")
	ErrResponse       = errors.New("secure channel: malformed response")
	ErrConfig         = errors.New("secure channel: invalid configuration")
)

// Engine owns all cryptographic state. Only the Channel invokes it.
type Engine interface {
	Authenticate(host, data []byte) (apdu.Command, error)
	Protect(apdu.Command) (apdu.Command, error)
	Verify(apdu.Response) (apdu.Response, error)
	DEK() (keyset.DEK, error)
	Zero()
}

// responseController is implemented only by protocols that support
// BEGIN and END R-MAC SESSION. SCP02 i=15 and i=55 have no such mode.
type responseController interface {
	PrepareRMAC(apdu.Command) error
}

type stage byte

const (
	closed stage = iota
	initial
	challengeSent
	authenticationSent
	readyForCommand
	awaitingResponse
	transmitting
)

// Channel serializes the handshake and exactly one outstanding command.
// Closing a channel discards the engine so that no exchange can resume.
type Channel struct {
	mu                sync.Mutex
	engine            Engine
	number            int
	version           byte
	width, mac, block int
	cancel            context.CancelFunc
	stage             stage
	host              []byte
}

// New uses the command protection bits shared by Amendment D review v1.1.2.6 §7.1.2.3
// and GPCS v2.3.1 §E.5.2.3. The MAC width equals the challenge width.
func New(e Engine, number int, version byte, width, block int, level byte) *Channel {
	s := &Channel{engine: e, number: number, version: version, width: width, stage: initial}
	if level&1 != 0 {
		s.mac = width
	}
	if level&2 != 0 {
		s.block = block
	}
	return s
}

// AppendHeader encodes protected Lc for the complete MAC input. GPCS
// v2.3.1 §11.1.5.1 uses three bytes above the short APDU boundary.
func AppendHeader(dst []byte, c apdu.Command, mac int) []byte {
	dst = append(dst, c.CLA, c.INS, c.P1, c.P2)
	n := len(c.Data) + mac
	if n > 255 {
		return binary.BigEndian.AppendUint16(append(dst, 0), uint16(n))
	}
	return append(dst, byte(n))
}

// Open reserves both steps of the handshake. GET RESPONSE, when required,
// is part of the same exchange as INITIALIZE UPDATE (TS 102 221 V18.4.0
// §§C.1.4–6). No other caller may advance the session between steps.
func (s *Channel) Open(ctx context.Context, tx card.Transmitter) error {
	return s.reserve(ctx, tx, initial, func(tx card.Transmitter) error {
		update, err := s.initializeLocked(nil)
		if err != nil {
			return err
		}
		response, err := s.exchangeLocked(ctx, tx, update, 0, 0)
		if err != nil {
			return err
		}
		auth, err := s.authenticateLocked(response)
		if err != nil {
			return err
		}
		response, err = s.exchangeLocked(ctx, tx, auth, 0, s.width)
		if err != nil {
			return err
		}
		return s.confirmLocked(response)
	})
}

// Wait for the card without holding the channel mutex or consuming a
// challenge, counter or MAC. Zero or a manual operation may win the race.
func (s *Channel) reserve(ctx context.Context, tx card.Transmitter, want stage, fn func(card.Transmitter) error) error {
	if s == nil {
		return ErrState
	}
	if tx == nil {
		return ErrConfig
	}
	check := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if s.stage != want {
			return ErrState
		}
		return nil
	}
	s.mu.Lock()
	err := check()
	s.mu.Unlock()
	if err != nil {
		return err
	}
	return card.Reserve(ctx, tx, func(held card.Transmitter) error {
		s.mu.Lock()
		defer s.mu.Unlock()
		if err := check(); err != nil {
			return err
		}
		return fn(held)
	})
}

func (s *Channel) InitializeUpdate(host []byte) (apdu.Command, error) {
	if s == nil {
		return apdu.Command{}, ErrState
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.initializeLocked(host)
}

func (s *Channel) initializeLocked(host []byte) (apdu.Command, error) {
	if s.stage != initial {
		return apdu.Command{}, ErrState
	}
	if host == nil {
		host = make([]byte, s.width)
		if _, err := rand.Read(host); err != nil {
			return apdu.Command{}, err
		}
	} else if len(host) != s.width {
		return apdu.Command{}, ErrChallenge
	}
	s.host = bytes.Clone(host)
	s.stage = challengeSent
	return (apdu.Command{CLA: 0x80, INS: 0x50, P1: s.version, Data: bytes.Clone(host), Le: 256}).WithChannel(s.number)
}

func (s *Channel) ExternalAuthenticate(r apdu.Response) (apdu.Command, error) {
	if s == nil {
		return apdu.Command{}, ErrState
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.authenticateLocked(r)
}

func (s *Channel) authenticateLocked(r apdu.Response) (apdu.Command, error) {
	if s.stage != challengeSent {
		return apdu.Command{}, ErrState
	}
	if r.SW != 0x9000 {
		// On 61xx the challenge stays pending until the caller supplies
		// the complete INITIALIZE UPDATE response (TS 102 221 §C.1.6).
		if r.SW.SW1() != 0x61 {
			s.close()
		}
		return apdu.Command{}, &apdu.StatusError{SW: r.SW}
	}
	c, err := s.engine.Authenticate(s.host, r.Data)
	if err != nil {
		s.close()
		return apdu.Command{}, err
	}
	clear(s.host)
	s.host = nil
	s.stage = authenticationSent
	return s.wire(c), nil
}

func (s *Channel) Confirm(r apdu.Response) error {
	if s == nil {
		return ErrState
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.confirmLocked(r)
}

func (s *Channel) confirmLocked(r apdu.Response) error {
	if s.stage != authenticationSent {
		return ErrState
	}
	if r.SW != 0x9000 {
		s.close()
		return &apdu.StatusError{SW: r.SW}
	}
	if len(r.Data) != 0 {
		s.close()
		return ErrResponse
	}
	s.stage = readyForCommand
	return nil
}

// GPCS v2.3.1 §§11.1.4 and E.4.4, Amendment D review v1.1.2.6 §6.2.4.
// MAC input always uses channel zero. Encode channels 4..19 and move
// the secure messaging indication only after computing the MAC.
func (s *Channel) wire(c apdu.Command) apdu.Command {
	if s.number < 4 {
		c.CLA |= byte(s.number)
	} else {
		c.CLA = c.CLA&0x90 | 0x40 | (c.CLA&4)<<3 | byte(s.number-4)
	}
	return c
}

func (s *Channel) Wrap(c apdu.Command) (apdu.Command, error) {
	if s == nil {
		return apdu.Command{}, ErrState
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stage != readyForCommand {
		return apdu.Command{}, ErrState
	}
	if len(c.Data) > s.MaxCommandData() {
		return apdu.Command{}, apdu.ErrLength
	}
	protected, err := s.protect(c, 255)
	if err != nil {
		return apdu.Command{}, err
	}
	s.stage = awaitingResponse
	return protected, nil
}

func (s *Channel) protect(c apdu.Command, limit int) (apdu.Command, error) {
	n := len(c.Data)
	if n > apdu.MaxLc {
		return apdu.Command{}, apdu.ErrLength
	}
	if s.block != 0 && n > 0 {
		n += s.block - n%s.block
	}
	if err := chain.Check(c, n+s.mac, limit, s.mac); err != nil {
		return apdu.Command{}, err
	}
	if ch := apdu.Channel(c.CLA); ch != 0 && ch != s.number {
		return apdu.Command{}, apdu.ErrChannel
	}
	if c.CLA&0x20 != 0 || c.CLA&0x40 == 0 && c.CLA&0x0c != 0 {
		return apdu.Command{}, apdu.ErrChannel
	}
	c.CLA &= 0x90
	if c.CLA&0x80 != 0 && (c.INS == 0x7a || c.INS == 0x78) {
		ctrl, ok := s.engine.(responseController)
		if !ok {
			return apdu.Command{}, ErrConfig
		}
		if err := ctrl.PrepareRMAC(c); err != nil {
			return apdu.Command{}, err
		}
	}
	// Own the command before protection. Reserve exactly the checked
	// space for padding and the MAC, including for a data-free command.
	if n+s.mac != 0 || c.Data != nil {
		data := make([]byte, len(c.Data), n+s.mac)
		copy(data, c.Data)
		c.Data = data
	}
	cmd, err := s.engine.Protect(c)
	if err != nil {
		clear(c.Data)
		s.close()
		return apdu.Command{}, err
	}
	return s.wire(cmd), nil
}

func (s *Channel) Unwrap(r apdu.Response) (apdu.Response, error) {
	if s == nil {
		return apdu.Response{}, ErrState
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stage != awaitingResponse {
		return apdu.Response{}, ErrState
	}
	// A continuation is only part of the protected response. Treating
	// it as final would advance the channel before R-MAC verification.
	if len(r.Data) > 256 || r.SW.SW1() == 0x61 {
		s.close()
		return apdu.Response{}, ErrResponse
	}
	r.Data = bytes.Clone(r.Data)
	return s.verify(r)
}

func (s *Channel) verify(r apdu.Response) (apdu.Response, error) {
	result, err := s.engine.Verify(r)
	if err != nil {
		s.close()
		return apdu.Response{}, err
	}
	s.stage = readyForCommand
	return result, nil
}

func (s *Channel) DEK() (keyset.DEK, error) {
	if s == nil {
		return keyset.DEK{}, ErrState
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stage != readyForCommand {
		return keyset.DEK{}, ErrState
	}
	return s.engine.DEK()
}

func (s *Channel) MaxCommandData() int {
	if s == nil {
		return 0
	}
	n := 255 - s.mac
	if s.block != 0 {
		n = n/s.block*s.block - 1
	}
	return n
}

func (s *Channel) Zero() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.close()
}

func (s *Channel) close() {
	if s.cancel != nil {
		s.cancel()
		s.cancel = nil
	}
	if s.engine != nil {
		s.engine.Zero()
	}
	s.engine = nil
	clear(s.host)
	s.host = nil
	s.stage = closed
}

// Pad appends the mandatory 80 octet and zeroes to an owned buffer
// up to the next block boundary (GPCS v2.3.1 §§B.1.3, B.2.3).
func Pad(input []byte, size int) []byte {
	dst := append(input, make([]byte, size-len(input)%size)...)
	dst[len(input)] = 0x80
	return dst
}

// Transmit keeps the exchange exclusive without holding the channel
// mutex across user transport code. Zero may cancel an in-flight call.
func (s *Channel) Transmit(ctx context.Context, tx card.Transmitter, c apdu.Command, limit int) (apdu.Response, error) {
	var out apdu.Response
	err := s.reserve(ctx, tx, readyForCommand, func(tx card.Transmitter) error {
		protected, err := s.protect(c, limit)
		if err != nil {
			return err
		}
		r, err := s.exchangeLocked(ctx, tx, protected, limit, s.mac)
		if err != nil {
			return err
		}
		out, err = s.verify(r)
		return err
	})
	return out, err
}

// exchangeLocked temporarily releases the mutex while calling the
// transport. Only Zero can change the stage while an exchange is pending.
func (s *Channel) exchangeLocked(ctx context.Context, tx card.Transmitter, c apdu.Command, limit, mac int) (apdu.Response, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	previous := s.stage
	s.cancel = cancel
	s.stage = transmitting
	completed := false
	defer func() {
		// The inner defer reacquires mu even if the transport panics.
		if !completed {
			s.close()
		}
	}()
	r, err := func() (apdu.Response, error) {
		s.mu.Unlock()
		defer s.mu.Lock()
		return chain.Send(ctx, tx, c, limit, mac)
	}()
	if s.stage != transmitting {
		if err := ctx.Err(); err != nil {
			return apdu.Response{}, err
		}
		return apdu.Response{}, ErrState
	}
	if err != nil {
		if errors.Is(err, chain.ErrResponse) {
			return apdu.Response{}, fmt.Errorf("%w: %w", ErrResponse, err)
		}
		return apdu.Response{}, err
	}
	s.cancel = nil
	s.stage = previous
	completed = true
	return r, nil
}
