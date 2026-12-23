// Package scp02 implements explicit SCP02 i=15 and i=55 for deployed
// GlobalPlatform v2.3.1 cards. GPCS v2.4 removed this protocol. The
// caller must explicitly enable legacy use on each new session.
package scp02

import (
	"context"
	"errors"

	"github.com/gomaja-labs/go-gp-card/internal/sm"
	"github.com/gomaja-labs/go-gp-card/keyset"
	"github.com/gomaja-labs/go-uicc/aid"
	"github.com/gomaja-labs/go-uicc/apdu"
	"github.com/gomaja-labs/go-uicc/card"
)

var (
	ErrLegacyDisabled = errors.New("scp02: legacy use requires LegacyOptIn")
	ErrConfig         = sm.ErrConfig
	ErrState          = sm.ErrState
	ErrChallenge      = sm.ErrChallenge
	ErrAuthentication = sm.ErrAuthentication
	ErrResponse       = sm.ErrResponse
)

type Policy byte

const LegacyOptIn Policy = 1

// Implementation selects the provisioned SCP02 option (GPCS v2.3.1
// §E.1.1). The card does not send this option in INITIALIZE UPDATE.
type Implementation byte

const (
	I15 Implementation = 0x15 // unspecified challenge algorithm
	I55 Implementation = 0x55 // pseudo-random challenge bound to the AID
)

// SecurityLevel is the EXTERNAL AUTHENTICATE P1 bit mask allowed by
// these two implementations (GPCS v2.3.1 §§E.1.1, E.5.2.3).
type SecurityLevel byte

const (
	AuthenticationOnly SecurityLevel = 0
	CMAC               SecurityLevel = 1
	CDecryption        SecurityLevel = 2
)

func (level SecurityLevel) Valid() bool {
	return level == AuthenticationOnly || level == CMAC || level == CMAC|CDecryption
}

type Config struct {
	// Keys contains already diversified 16-byte double-length DES keys
	// 01 (ENC), 02 (MAC), 03 (DEK).
	Keys           keyset.KeySet
	Implementation Implementation
	Level          SecurityLevel
	Channel        int
	// AID is the application invoking the secure channel. Required for i=55.
	AID aid.AID
	// AllowPlaintext explicitly enables AuthenticationOnly.
	AllowPlaintext bool
	// FirstAvailable selects P1=00 while still checking the returned KVN.
	FirstAvailable bool
}

// Session represents a single explicit channel. All copies share state.
// Discard the session after transport loss.
type Session struct{ ch *sm.Channel }

// New requires LegacyOptIn and copies the three two-key triple DES keys.
func New(policy Policy, c Config) (*Session, error) {
	if policy != LegacyOptIn {
		return nil, ErrLegacyDisabled
	}
	if c.Implementation != I15 && c.Implementation != I55 ||
		!c.Level.Valid() || c.Level == AuthenticationOnly && !c.AllowPlaintext ||
		c.Channel < 0 || c.Channel > 19 || (c.Implementation == I55 || c.AID != "") && !c.AID.Valid() {
		return nil, ErrConfig
	}
	keys, err := sm.CopyKeys(c.Keys, keyset.DES)
	if err != nil {
		return nil, err
	}
	e := &engine{keys: keys, version: c.Keys.Version, impl: c.Implementation, level: c.Level, aid: c.AID}
	p1 := byte(c.Keys.Version)
	if c.FirstAvailable {
		p1 = 0
	}
	return &Session{ch: sm.New(e, c.Channel, p1, 8, 8, byte(c.Level))}, nil
}

// Open sends INITIALIZE UPDATE with a fresh challenge, verifies the
// complete card response and sends EXTERNAL AUTHENTICATE. Open reserves
// both steps when tx implements card.Reserver. A timeout waiting for the
// reservation leaves the session unopened. Discard it if the handshake fails.
func (s Session) Open(ctx context.Context, tx card.Transmitter) error {
	return s.ch.Open(ctx, tx)
}

// InitializeUpdate starts the session (GPCS v2.3.1 §E.5.1). Pass nil
// to generate a random challenge. Any supplied challenge must be fresh
// and unpredictable in production.
func (s Session) InitializeUpdate(host []byte) (apdu.Command, error) {
	return s.ch.InitializeUpdate(host)
}

// ExternalAuthenticate verifies the card before emitting the host
// cryptogram and C-MAC (GPCS v2.3.1 §§E.4.2, E.5.2).
// A 61xx status leaves the challenge pending. Collect the entire
// response and pass it again, or use Open for both handshake steps.
func (s Session) ExternalAuthenticate(r apdu.Response) (apdu.Command, error) {
	return s.ch.ExternalAuthenticate(r)
}

// Confirm requires a successful, empty EXTERNAL AUTHENTICATE response.
func (s Session) Confirm(r apdu.Response) error { return s.ch.Confirm(r) }

// MaxCommandData reports the short APDU payload budget before protection.
func (s Session) MaxCommandData() int { return s.ch.MaxCommandData() }

// Wrap protects an unprotected short APDU on the configured channel.
func (s Session) Wrap(c apdu.Command) (apdu.Command, error) { return s.ch.Wrap(c) }

// Unwrap records the response. Both i=15 and i=55 lack R-MAC.
// The response and its status are unauthenticated.
// Use Transmit for 61xx continuations. A partial response closes the session.
func (s Session) Unwrap(r apdu.Response) (apdu.Response, error) { return s.ch.Unwrap(r) }

// DEK returns an independent copy of S-DEK (GPCS v2.3.1 §E.4.7).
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
