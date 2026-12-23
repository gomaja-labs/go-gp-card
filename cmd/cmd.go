// Package cmd builds short GlobalPlatform APDUs and parses response data.
// Commands are unprotected on logical channel zero. Use apdu.Command.WithChannel
// or a secure session before transmission as required by the transport.
// AllowChaining permits a logical message larger than a short APDU.
// Pass that message to Transmit or a secure session's Transmit method.
// Direct serialization would incorrectly produce an extended APDU.
package cmd

import (
	"context"
	"errors"

	"github.com/gomaja-labs/go-gp-card/internal/chain"
	"github.com/gomaja-labs/go-uicc/apdu"
	"github.com/gomaja-labs/go-uicc/card"
)

var (
	ErrParameters = errors.New("cmd: invalid parameters")
	ErrResponse   = errors.New("cmd: malformed response")
)

// GPCS v2.3.1 §11.1.5 specifies short APDUs and BER lengths
// within the data field. Callers must bound the field before encoding.
func appendLength(dst []byte, n int) []byte {
	switch {
	case n < 128:
		return append(dst, byte(n))
	case n < 256:
		return append(dst, 0x81, byte(n))
	default:
		return append(dst, 0x82, byte(n>>8), byte(n))
	}
}

func command(ins, p1, p2 byte, data []byte, le int) (apdu.Command, error) {
	return message(ins, p1, p2, data, le, false)
}

func limit(chaining bool) int {
	if chaining {
		return apdu.MaxLc
	}
	return 255
}

func message(ins, p1, p2 byte, data []byte, le int, chaining bool) (apdu.Command, error) {
	if len(data) > limit(chaining) {
		return apdu.Command{}, apdu.ErrLength
	}
	return apdu.Command{CLA: 0x80, INS: ins, P1: p1, P2: p2, Data: data, Le: le}, nil
}

// Transmit sends a plain command, handling P1.b8 fragmentation and 61xx
// response chaining (GPCS v2.3.1 §§11.1.5.1–2). Use a shared card.Reserver
// or serialize access externally. The transmitter can return complete
// responses or pass through 61xx and 6Cxx. On a data-free 6Cxx, a case 2
// command gets one retry with corrected Le (TS 102 221 V18.4.0 §C.1.5).
// A zero limit permits 255 data bytes.
// For secure messaging use the appropriate session's Transmit method.
func Transmit(ctx context.Context, tx card.Transmitter, c apdu.Command, limit int) (apdu.Response, error) {
	if c.CLA&0x20 != 0 || c.CLA&0x40 == 0 && c.CLA&12 != 0 {
		return apdu.Response{}, apdu.ErrChannel
	}
	return chain.Send(ctx, tx, c, limit, 0)
}
