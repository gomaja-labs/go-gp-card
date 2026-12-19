// Package chain handles GlobalPlatform command and response fragmentation.
package chain

import (
	"bytes"
	"context"
	"errors"

	"github.com/gomaja-labs/go-uicc/apdu"
	"github.com/gomaja-labs/go-uicc/card"
)

var (
	ErrChain    = errors.New("invalid GlobalPlatform command chain")
	ErrResponse = errors.New("invalid GlobalPlatform response chain")
)

// Check tests the final size before committing any secure channel state.
// Only DELETE, INSTALL and PUT KEY use this form of P1.b8 chaining
// (GPCS v2.3.1 §11.1.5.1). LOAD and STORE DATA use block numbers.
func Check(c apdu.Command, size, limit, mac int) error {
	if limit == 0 {
		limit = 255
	}
	if limit < 1 || limit > 255 || mac < 0 || mac > limit || size < mac || size > apdu.MaxLc || c.Extended || c.Le < 0 || c.Le > 256 {
		return apdu.ErrLength
	}
	switch c.INS {
	case 0xd8, 0xe4, 0xe6:
		if c.P1&0x80 != 0 {
			return ErrChain
		}
	default:
		if size > limit {
			return apdu.ErrLength
		}
	}
	return nil
}

// Send requires the complete protected data. The trailing MAC must fit
// intact in the final fragment. No ambiguous failure is ever retried.
func Send(ctx context.Context, tx card.Transmitter, c apdu.Command, limit, mac int) (apdu.Response, error) {
	if tx == nil {
		return apdu.Response{}, ErrChain
	}
	if limit == 0 {
		limit = 255
	}
	if err := Check(c, len(c.Data), limit, mac); err != nil {
		return apdu.Response{}, err
	}
	data := c.Data
	for {
		if err := ctx.Err(); err != nil {
			return apdu.Response{}, err
		}
		n := len(data)
		part := c
		if n > limit {
			n = min(limit, n-mac)
			part.P1 |= 0x80
		}
		part.Data = bytes.Clone(data[:n])
		data = data[n:]
		r, err := exchange(ctx, tx, part)
		if err != nil {
			return apdu.Response{}, err
		}
		if len(data) == 0 {
			return collect(ctx, tx, apdu.Channel(c.CLA), r)
		}
		if r.SW != 0x9000 {
			return apdu.Response{}, &apdu.StatusError{SW: r.SW}
		}
		if len(r.Data) != 0 {
			return apdu.Response{}, ErrResponse
		}
	}
}

// TS 102 221 V18.4.0 §C.1.5. Correct a case 2 Le at most once per
// APDU, including GET RESPONSE. Never replay data or a command MAC.
func exchange(ctx context.Context, tx card.Transmitter, c apdu.Command) (apdu.Response, error) {
	r, err := tx.Transmit(ctx, c)
	if err != nil || c.Le == 0 || len(c.Data) != 0 || r.SW.SW1() != 0x6c || len(r.Data) != 0 {
		return r, err
	}
	if err := ctx.Err(); err != nil {
		return apdu.Response{}, err
	}
	c.Le = r.SW.Length()
	return tx.Transmit(ctx, c)
}

// GPCS §11.1.5.2, TS 102 221 V18.4.0 §§12.1.1 and C.1.4. GET RESPONSE
// stays on the same logical channel, with no additional secure messaging.
// Bound both the response length and the number of empty continuations.
func collect(ctx context.Context, tx card.Transmitter, ch int, r apdu.Response) (apdu.Response, error) {
	var data []byte
	for i := 0; ; i++ {
		if err := ctx.Err(); err != nil {
			return apdu.Response{}, err
		}
		if len(r.Data) > 256 || len(data)+len(r.Data) > 65536 {
			return apdu.Response{}, ErrResponse
		}
		data = append(data, r.Data...)
		if r.SW.SW1() != 0x61 {
			return apdu.Response{SW: r.SW, Data: data}, nil
		}
		if i >= 256 {
			return apdu.Response{}, ErrResponse
		}
		c, err := apdu.GetResponse(r.SW.Length())
		if err != nil {
			return apdu.Response{}, err
		}
		c, err = c.WithChannel(ch)
		if err != nil {
			return apdu.Response{}, err
		}
		r, err = exchange(ctx, tx, c)
		if err != nil {
			return apdu.Response{}, err
		}
	}
}
