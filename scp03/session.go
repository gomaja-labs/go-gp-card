// Package scp03 implements the host side of GlobalPlatform SCP03,
// including both S8 and S16. Section numbers refer to the public review
// of Amendment D v1.1.2.6 for the v1.2 release.
package scp03

import (
	"context"

	"github.com/gomaja-labs/go-gp-card/internal/sm"
	"github.com/gomaja-labs/go-gp-card/keyset"
	"github.com/gomaja-labs/go-uicc/aid"
	"github.com/gomaja-labs/go-uicc/apdu"
	"github.com/gomaja-labs/go-uicc/card"
)

var (
	ErrConfig         = sm.ErrConfig
	ErrState          = sm.ErrState
	ErrChallenge      = sm.ErrChallenge
	ErrAuthentication = sm.ErrAuthentication
	ErrResponse       = sm.ErrResponse
)

// Mode selects the challenge, cryptogram and transmitted MAC widths
// (Amendment D review v1.1.2.6 §5.1).
type Mode byte

const (
	S8  Mode = 8
	S16 Mode = 16
)

// SecurityLevel is the EXTERNAL AUTHENTICATE P1 bit mask
// (Amendment D review v1.1.2.6 §7.1.2.3).
type SecurityLevel byte

const (
	AuthenticationOnly SecurityLevel = 0
	CMAC               SecurityLevel = 0x01
	CDecryption        SecurityLevel = 0x02
	RMAC               SecurityLevel = 0x10
	REncryption        SecurityLevel = 0x20
)

func (level SecurityLevel) Valid() bool {
	switch level {
	case AuthenticationOnly, CMAC, CMAC | CDecryption, CMAC | RMAC, CMAC | CDecryption | RMAC, CMAC | CDecryption | RMAC | REncryption:
		return true
	}
	return false
}

type Config struct {
	// Keys contains already diversified AES keys 01 (ENC), 02 (MAC), 03 (DEK).
	Keys  keyset.KeySet
	Mode  Mode
	Level SecurityLevel
	// Channel is the logical channel from 0 to 19.
	Channel int
	// AID identifies the invoking application. Required for pseudo-random
	// card challenge verification under Amendment D review v1.1.2.6 §6.2.2.1.
	AID aid.AID
	// AllowPlaintext explicitly enables AuthenticationOnly.
	AllowPlaintext bool
	// FirstAvailable selects P1=00 while still checking the returned KVN.
	FirstAvailable bool
}

// Session represents a single explicit channel. Copies share state. Finish
// each exchange before starting another. Discard a session on transport loss.
type Session struct{ ch *sm.Channel }

// New copies the three static keys. It never falls back to another
// security level, mode, version or protocol.
func New(c Config) (*Session, error) {
	if c.Mode != S8 && c.Mode != S16 || !c.Level.Valid() || c.Level == AuthenticationOnly && !c.AllowPlaintext ||
		c.Channel < 0 || c.Channel > 19 || c.AID != "" && !c.AID.Valid() {
		return nil, ErrConfig
	}
	keys, err := sm.CopyKeys(c.Keys, keyset.AES)
	if err != nil {
		return nil, err
	}
	e := &engine{keys: keys, version: c.Keys.Version, mode: c.Mode, level: c.Level, aid: c.AID}
	p1 := byte(c.Keys.Version)
	if c.FirstAvailable {
		p1 = 0
	}
	return &Session{ch: sm.New(e, c.Channel, p1, int(c.Mode), 16, byte(c.Level))}, nil
}

// Open sends INITIALIZE UPDATE with a fresh challenge, verifies the
// complete card response and sends EXTERNAL AUTHENTICATE. Open reserves
// both steps when tx implements card.Reserver. A timeout waiting for the
// reservation leaves the session unopened. Discard it if the handshake fails.
func (s Session) Open(ctx context.Context, tx card.Transmitter) error {
	return s.ch.Open(ctx, tx)
}

// InitializeUpdate starts the session (Amendment D review v1.1.2.6 §7.1.1).
// Pass nil to generate a random challenge. Any supplied challenge must
// be fresh and unpredictable in production.
func (s Session) InitializeUpdate(host []byte) (apdu.Command, error) {
	return s.ch.InitializeUpdate(host)
}

// ExternalAuthenticate verifies the card before emitting the host
// cryptogram and C-MAC (Amendment D review v1.1.2.6 §§6.2.2–3, 7.1.2).
// A 61xx status leaves the challenge pending. Collect the entire
// response and pass it again, or use Open for both handshake steps.
func (s Session) ExternalAuthenticate(r apdu.Response) (apdu.Command, error) {
	return s.ch.ExternalAuthenticate(r)
}

// Confirm requires a successful, empty EXTERNAL AUTHENTICATE response.
func (s Session) Confirm(r apdu.Response) error { return s.ch.Confirm(r) }

// MaxCommandData reports the short APDU payload budget before protection.
func (s Session) MaxCommandData() int { return s.ch.MaxCommandData() }

// Wrap protects an unprotected short APDU for the configured logical channel.
func (s Session) Wrap(c apdu.Command) (apdu.Command, error) { return s.ch.Wrap(c) }

// Unwrap verifies and decrypts one response as negotiated. Status-only
// errors are unauthenticated per Amendment D review v1.1.2.6 §6.2.5. Check SW.
// Use Transmit for 61xx continuations. A partial response closes the session.
func (s Session) Unwrap(r apdu.Response) (apdu.Response, error) { return s.ch.Unwrap(r) }

// DEK returns an independent copy of Key-DEK (Amendment D review v1.1.2.6 §6.2.8).
// The caller must zero the copy separately.
func (s Session) DEK() (keyset.DEK, error) { return s.ch.DEK() }

// Zero closes the session and clears its owned key bytes.
func (s Session) Zero()          { s.ch.Zero() }
func (Session) String() string   { return "[REDACTED]" }
func (Session) GoString() string { return "[REDACTED]" }

// Transmit protects the complete command, sends short APDUs, follows
// 61xx, then processes the full response (GPCS §§11.1.5.1–2). Supply
// complete responses or pass through 61xx and 6Cxx. Share one card.Reserver
// across logical channels or serialize access to the card externally.
// A zero limit allows 255 bytes per command. Use the card's supported
// limit when smaller. Transport failures close the session.
func (s Session) Transmit(ctx context.Context, tx card.Transmitter, c apdu.Command, limit int) (apdu.Response, error) {
	return s.ch.Transmit(ctx, tx, c, limit)
}
