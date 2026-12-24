package scp02

import (
	"crypto/des"
	"crypto/subtle"
	"encoding/binary"

	"github.com/gomaja-labs/go-gp-card/internal/sm"
	"github.com/gomaja-labs/go-gp-card/keyset"
	"github.com/gomaja-labs/go-uicc/aid"
	"github.com/gomaja-labs/go-uicc/apdu"
)

// Update contains unauthenticated INITIALIZE UPDATE fields. Use
// Session.ExternalAuthenticate to verify the card cryptogram.
type Update struct {
	Diversification [10]byte
	Version         keyset.KeyVersionNumber
	Sequence        uint16
	CardChallenge   [6]byte
	CardCryptogram  [8]byte
}

// ParseInitializeUpdate parses the response data of GPCS v2.3.1 §E.5.1.6.
func ParseInitializeUpdate(data []byte) (Update, error) {
	if len(data) != 28 || data[11] != 2 {
		return Update{}, ErrResponse
	}
	return Update{Diversification: [10]byte(data[:10]), Version: keyset.KeyVersionNumber(data[10]),
		Sequence: binary.BigEndian.Uint16(data[12:14]), CardChallenge: [6]byte(data[14:20]),
		CardCryptogram: [8]byte(data[20:])}, nil
}

type engine struct {
	keys          sm.Keys
	version       keyset.KeyVersionNumber
	impl          Implementation
	level         SecurityLevel
	aid           aid.AID
	enc, mac, dek []byte
	chain         [8]byte
}

func (e *engine) Authenticate(host, data []byte) (apdu.Command, error) {
	u, err := ParseInitializeUpdate(data)
	if err != nil {
		return apdu.Command{}, err
	}
	if u.Version != e.version {
		return apdu.Command{}, ErrAuthentication
	}
	e.mac, err = derive(e.keys[1], u.Sequence, 0x0101)
	if err != nil {
		return apdu.Command{}, err
	}
	if e.impl == I55 {
		// GPCS v2.3.1 §E.4.2.3, the first six octets of the MAC over the AID.
		challenge, err := retailMAC(e.mac, e.aid.Bytes(), nil)
		if err != nil {
			return apdu.Command{}, err
		}
		if subtle.ConstantTimeCompare(challenge[:6], u.CardChallenge[:]) != 1 {
			return apdu.Command{}, ErrAuthentication
		}
	}
	e.enc, err = derive(e.keys[0], u.Sequence, 0x0182)
	if err != nil {
		return apdu.Command{}, err
	}
	// GPCS v2.3.1 §§E.4.2.1–2. The two cryptograms reverse the order
	// of the host challenge and the combined sequence and card challenge.
	cardPart := data[12:20]
	expected, err := cryptogram(e.enc, host, cardPart)
	if err != nil {
		return apdu.Command{}, err
	}
	if subtle.ConstantTimeCompare(expected[:], u.CardCryptogram[:]) != 1 {
		return apdu.Command{}, ErrAuthentication
	}
	hc, err := cryptogram(e.enc, cardPart, host)
	if err != nil {
		return apdu.Command{}, err
	}
	e.dek, err = derive(e.keys[2], u.Sequence, 0x0181)
	if err != nil {
		return apdu.Command{}, err
	}
	e.keys.Zero()
	return e.protect(apdu.Command{CLA: 0x80, INS: 0x82, P1: byte(e.level), Data: hc[:]}, true)
}

func (e *engine) Protect(c apdu.Command) (apdu.Command, error) {
	if e.level == AuthenticationOnly {
		return c, nil
	}
	return e.protect(c, false)
}

// GPCS v2.3.1 §§E.4.4, E.4.6. For i=15 and i=55, the MAC covers the
// modified header with plaintext Lc + 8 and the unencrypted command data.
// Encryption is applied afterwards and excludes the C-MAC.
func (e *engine) protect(c apdu.Command, first bool) (apdu.Command, error) {
	c.CLA |= 4
	// Reserve the complete input, including the retail MAC padding.
	msg := sm.AppendHeader(make([]byte, 0, 7+len(c.Data)+des.BlockSize), c, 8)
	msg = append(msg, c.Data...)
	defer clear(msg)
	var iv *[8]byte
	if !first {
		iv = &e.chain
	}
	mac, err := retailMAC(e.mac, msg, iv)
	if err != nil {
		return apdu.Command{}, err
	}
	if !first && e.level&CDecryption != 0 && len(c.Data) > 0 {
		padded := sm.Pad(c.Data, des.BlockSize)
		if err = encrypt(e.enc, padded); err != nil {
			clear(padded)
			return apdu.Command{}, err
		}
		c.Data = padded
	}
	e.chain = mac
	c.Data = append(c.Data, mac[:]...)
	return c, nil
}

func (*engine) Verify(r apdu.Response) (apdu.Response, error) { return r, nil }

func (e *engine) DEK() (keyset.DEK, error) {
	k, err := keyset.NewKey(3, keyset.DES, e.dek)
	if err != nil {
		return keyset.DEK{}, err
	}
	return keyset.DEK{Version: e.version, Key: k, Mode: keyset.LegacySession}, nil
}

func (e *engine) Zero() {
	e.keys.Zero()
	clear(e.enc)
	clear(e.mac)
	clear(e.dek)
	*e = engine{}
}
