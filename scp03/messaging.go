package scp03

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/subtle"
	"encoding/binary"
	"math"

	"github.com/gomaja-labs/go-gp-card/internal/cmac"
	"github.com/gomaja-labs/go-gp-card/internal/sm"
	"github.com/gomaja-labs/go-uicc/apdu"
)

// Amendment D review v1.1.2.6 §§6.2.3–4. Retain all 16 bytes even for S8.
// The normalized CLA and protected Lc are covered. Le is excluded.
func (e *engine) sign(c apdu.Command) (apdu.Command, error) {
	key, err := aes.NewCipher(e.mac)
	if err != nil {
		return apdu.Command{}, err
	}
	c.CLA |= 4
	// Short commands fit on the stack. Leave space for a three-byte
	// Lc when Transmit protects a complete chained command.
	var scratch [aes.BlockSize + 7 + 255]byte
	msg := scratch[:0]
	if len(c.Data) > 255 {
		msg = make([]byte, 0, aes.BlockSize+7+len(c.Data))
	}
	msg = append(msg, e.chain[:]...)
	msg = sm.AppendHeader(msg, c, int(e.mode))
	msg = append(msg, c.Data...)
	e.chain = cmac.Sum(key, msg)
	clear(msg)
	c.Data = append(c.Data, e.chain[:e.mode]...)
	return c, nil
}

// Amendment D review v1.1.2.6 §§6.2.6–7. The most significant octet separates the
// two directions. Reject exhaustion of the local 64-bit counter.
func (e *engine) iv(key cipher.Block, response bool) []byte {
	var b [aes.BlockSize]byte
	binary.BigEndian.PutUint64(b[8:], e.counter)
	if response {
		b[0] = 0x80
	}
	key.Encrypt(b[:], b[:])
	return b[:]
}

func (e *engine) Protect(c apdu.Command) (apdu.Command, error) {
	if e.level == AuthenticationOnly {
		return c, nil
	}
	if e.level&CDecryption != 0 {
		if e.counter == math.MaxUint64 {
			return apdu.Command{}, ErrState
		}
		e.counter++
		if len(c.Data) > 0 {
			key, err := aes.NewCipher(e.enc)
			if err != nil {
				return apdu.Command{}, err
			}
			padded := sm.Pad(c.Data, aes.BlockSize)
			cipher.NewCBCEncrypter(key, e.iv(key, false)).CryptBlocks(padded, padded)
			c.Data = padded
		}
	}
	return e.sign(c)
}

// Amendment D review v1.1.2.6 §§6.2.5, 6.2.7. Authenticate ciphertext and status
// before decrypting. An R-MAC never replaces the C-MAC chaining value.
func (e *engine) unwrap(r apdu.Response) (apdu.Response, error) {
	level := e.level | e.extra
	if level&RMAC == 0 {
		return r, nil
	}
	if r.SW != 0x9000 && r.SW.SW1() != 0x62 && r.SW.SW1() != 0x63 {
		if len(r.Data) != 0 {
			return apdu.Response{}, ErrResponse
		}
		// UICC success includes 91xx and 92xx (TS 102 221 V18.4.0
		// tables 10.7 and 11.33). Never report an unverified success.
		if r.SW.Success() {
			return apdu.Response{}, ErrAuthentication
		}
		return r, nil
	}
	n := len(r.Data) - int(e.mode)
	if n < 0 {
		return apdu.Response{}, ErrAuthentication
	}
	key, err := aes.NewCipher(e.rmac)
	if err != nil {
		return apdu.Response{}, err
	}
	var scratch [aes.BlockSize + 256 + 2]byte
	msg := scratch[:0]
	if n > 256 {
		msg = make([]byte, 0, aes.BlockSize+n+2)
	}
	msg = append(msg, e.chain[:]...)
	msg = append(msg, r.Data[:n]...)
	msg = append(msg, r.SW.SW1(), r.SW.SW2())
	tag := cmac.Sum(key, msg)
	clear(msg)
	if subtle.ConstantTimeCompare(tag[:e.mode], r.Data[n:]) != 1 {
		return apdu.Response{}, ErrAuthentication
	}
	r.Data = r.Data[:n:n]
	if level&REncryption != 0 && n != 0 {
		if n%aes.BlockSize != 0 {
			return apdu.Response{}, ErrResponse
		}
		block, err := aes.NewCipher(e.enc)
		if err != nil {
			return apdu.Response{}, err
		}
		cipher.NewCBCDecrypter(block, e.iv(block, true)).CryptBlocks(r.Data, r.Data)
		end := n - 1
		for end >= n-aes.BlockSize && r.Data[end] == 0 {
			end--
		}
		if end <= 0 || end < n-aes.BlockSize || r.Data[end] != 0x80 {
			clear(r.Data)
			return apdu.Response{}, ErrResponse
		}
		clear(r.Data[end:])
		r.Data = r.Data[:end:end]
	}
	return r, nil
}
