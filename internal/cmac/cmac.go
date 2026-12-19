// Package cmac implements AES-CMAC for GlobalPlatform MACs and key derivation.
package cmac

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/subtle"
)

// double computes the next CMAC subkey without branching on key bits
// (NIST SP 800-38B §6.1, AES block size).
func double(k *[aes.BlockSize]byte) {
	var carry byte
	for i := len(k) - 1; i >= 0; i-- {
		next := k[i] >> 7
		k[i] = k[i]<<1 | carry
		carry = next
	}
	k[15] ^= 0x87 & (0 - carry)
}

// Sum returns the full chaining value (NIST SP 800-38B §6.2).
func Sum(key cipher.Block, input []byte) (tag [aes.BlockSize]byte) {
	var k [aes.BlockSize]byte
	key.Encrypt(k[:], k[:])
	double(&k)
	for len(input) > aes.BlockSize {
		subtle.XORBytes(tag[:], tag[:], input[:aes.BlockSize])
		key.Encrypt(tag[:], tag[:])
		input = input[aes.BlockSize:]
	}
	if len(input) < aes.BlockSize {
		double(&k)
		tag[len(input)] ^= 0x80
	}
	subtle.XORBytes(tag[:], tag[:], input)
	subtle.XORBytes(tag[:], tag[:], k[:])
	key.Encrypt(tag[:], tag[:])
	clear(k[:])
	return tag
}
