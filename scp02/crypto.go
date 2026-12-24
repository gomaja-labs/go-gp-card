package scp02

import (
	"crypto/cipher"
	"crypto/des"
	"crypto/subtle"
	"encoding/binary"

	"github.com/gomaja-labs/go-gp-card/internal/sm"
)

// GPCS v2.3.1 §B.1.1.1 uses K1, K2, K1 for double-length DES keys.
func triple(key []byte) (cipher.Block, error) {
	var k [24]byte
	copy(k[:], key)
	copy(k[16:], key[:8])
	defer clear(k[:])
	return des.NewTripleDESCipher(k[:])
}

func encrypt(key, data []byte) error {
	block, err := triple(key)
	if err != nil {
		return err
	}
	var zero [des.BlockSize]byte
	cipher.NewCBCEncrypter(block, zero[:]).CryptBlocks(data, data)
	return nil
}

// GPCS v2.3.1 §E.4.1. The derivation input is exactly two DES blocks.
func derive(key []byte, sequence, constant uint16) ([]byte, error) {
	data := make([]byte, 16)
	binary.BigEndian.PutUint16(data, constant)
	binary.BigEndian.PutUint16(data[2:], sequence)
	if err := encrypt(key, data); err != nil {
		return nil, err
	}
	return data, nil
}

// GPCS v2.3.1 §§B.1.2.1, E.4.2 use full triple DES for cryptograms.
func cryptogram(key, first, second []byte) ([8]byte, error) {
	var b [24]byte
	copy(b[:8], first)
	copy(b[8:16], second)
	b[16] = 0x80
	defer clear(b[:])
	if err := encrypt(key, b[:]); err != nil {
		return [8]byte{}, err
	}
	return [8]byte(b[16:]), nil
}

// GPCS v2.3.1 §§B.1.2.2, E.3.4. Use single DES for the prefix and
// triple DES for the final block. Only subsequent ICVs are encrypted.
// The caller passes a private scratch buffer, consumed and cleared here.
func retailMAC(key, data []byte, previous *[8]byte) ([8]byte, error) {
	single, err := des.NewCipher(key[:8])
	if err != nil {
		return [8]byte{}, err
	}
	last, err := triple(key)
	if err != nil {
		return [8]byte{}, err
	}
	var iv [8]byte
	if previous != nil {
		single.Encrypt(iv[:], previous[:])
	}
	p := sm.Pad(data, des.BlockSize)
	defer clear(p)
	n := len(p) - des.BlockSize
	if n > 0 {
		cipher.NewCBCEncrypter(single, iv[:]).CryptBlocks(p[:n], p[:n])
		copy(iv[:], p[n-8:n])
	}
	// The final CBC step needs only one block (GPCS §B.1.2.2).
	subtle.XORBytes(p[n:], p[n:], iv[:])
	last.Encrypt(p[n:], p[n:])
	return [8]byte(p[n:]), nil
}
