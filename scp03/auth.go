package scp03

import (
	"bytes"
	"crypto/aes"
	"crypto/subtle"

	"github.com/gomaja-labs/go-gp-card/internal/sm"
	"github.com/gomaja-labs/go-gp-card/keyset"
	"github.com/gomaja-labs/go-uicc/aid"
	"github.com/gomaja-labs/go-uicc/apdu"
)

// Update contains the unauthenticated INITIALIZE UPDATE response fields.
// Use Session.ExternalAuthenticate to verify the card cryptogram.
type Update struct {
	Diversification               [10]byte
	Version                       keyset.KeyVersionNumber
	Implementation                byte
	Mode                          Mode
	CardChallenge, CardCryptogram []byte
	Sequence                      []byte
}

// ParseInitializeUpdate parses the data field without the status bytes
// (Amendment D review v1.1.2.6 §5.1 table 5-1 and §7.1.1 table 7-3).
func ParseInitializeUpdate(data []byte) (Update, error) {
	if len(data) < 13 || data[11] != 3 {
		return Update{}, ErrResponse
	}
	i := data[12]
	if i&0x8e != 0 || i&0x60 == 0x40 {
		return Update{}, ErrResponse
	}
	mode := S8
	if i&1 != 0 {
		mode = S16
	}
	end := 13 + 2*int(mode)
	n := end
	if i&0x10 != 0 {
		n += 3
	}
	if len(data) != n {
		return Update{}, ErrResponse
	}
	// Amendment D review v1.1.2.6 §6.2.2.1. Zero is the reset value.
	// The card increments before generating even the first challenge.
	if n != end && [3]byte(data[end:]) == [3]byte{} {
		return Update{}, ErrResponse
	}
	return Update{
		Diversification: [10]byte(data[:10]), Version: keyset.KeyVersionNumber(data[10]),
		Implementation: i, Mode: mode,
		CardChallenge:  bytes.Clone(data[13 : 13+mode]),
		CardCryptogram: bytes.Clone(data[13+mode : end]),
		Sequence:       bytes.Clone(data[end:]),
	}, nil
}

type engine struct {
	keys               sm.Keys
	version            keyset.KeyVersionNumber
	mode               Mode
	level              SecurityLevel
	extra, next        SecurityLevel
	canEncryptResponse bool
	aid                aid.AID
	enc, mac, rmac     []byte
	chain              [aes.BlockSize]byte
	counter            uint64
}

func (e *engine) Authenticate(host, data []byte) (apdu.Command, error) {
	u, err := ParseInitializeUpdate(data)
	if err != nil {
		return apdu.Command{}, err
	}
	if u.Version != e.version || u.Mode != e.mode ||
		e.level&RMAC != 0 && u.Implementation&0x20 == 0 ||
		e.level&REncryption != 0 && u.Implementation&0x40 == 0 {
		return apdu.Command{}, ErrAuthentication
	}
	enc, err := aes.NewCipher(e.keys[0])
	if err != nil {
		return apdu.Command{}, err
	}
	mac, err := aes.NewCipher(e.keys[1])
	if err != nil {
		return apdu.Command{}, err
	}
	width := int(e.mode)
	// Amendment D review v1.1.2.6 §6.2.2.1 binds a pseudo-random challenge to the
	// sequence counter and the application invoking the secure channel.
	if len(u.Sequence) != 0 {
		if !e.aid.Valid() {
			return apdu.Command{}, ErrConfig
		}
		expected := derive(enc, 2, width, append(u.Sequence, e.aid.Bytes()...))
		defer clear(expected)
		if subtle.ConstantTimeCompare(expected, u.CardChallenge) != 1 {
			return apdu.Command{}, ErrAuthentication
		}
	}
	// Amendment D review v1.1.2.6 §§6.2.1–2. The context order is the same for both
	// cryptograms. The static DEK remains in use throughout the session.
	ctx := append(bytes.Clone(host), u.CardChallenge...)
	defer clear(ctx)
	n := len(e.keys[0])
	e.mac = derive(mac, 6, n, ctx)
	sessionMAC, err := aes.NewCipher(e.mac)
	if err != nil {
		return apdu.Command{}, err
	}
	card := derive(sessionMAC, 0, width, ctx)
	defer clear(card)
	if subtle.ConstantTimeCompare(card, u.CardCryptogram) != 1 {
		return apdu.Command{}, ErrAuthentication
	}
	e.enc = derive(enc, 4, n, ctx)
	e.canEncryptResponse = u.Implementation&0x40 != 0
	if u.Implementation&0x20 != 0 {
		e.rmac = derive(mac, 7, n, ctx)
	}
	clear(e.keys[0])
	clear(e.keys[1])
	e.keys[0], e.keys[1] = nil, nil
	hostCryptogram := derive(sessionMAC, 1, width, ctx)
	return e.sign(apdu.Command{CLA: 0x80, INS: 0x82, P1: byte(e.level), Data: hostCryptogram})
}

func (e *engine) DEK() (keyset.DEK, error) {
	k, err := keyset.NewKey(3, keyset.AES, e.keys[2])
	if err != nil {
		return keyset.DEK{}, err
	}
	return keyset.DEK{Version: e.version, Key: k, Mode: keyset.AESChannel}, nil
}

func (e *engine) Zero() {
	e.keys.Zero()
	clear(e.enc)
	clear(e.mac)
	clear(e.rmac)
	*e = engine{}
}
