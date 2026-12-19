package scp03

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"

	"github.com/gomaja-labs/go-gp-card/internal/cmac"
)

// Amendment D review v1.1.2.6 §4.1.5 fixes the input order for NIST SP 800-108
// Rev. 1 Update 1 §4.1. L is in bits and the counter follows L.
func derive(key cipher.Block, constant byte, n int, context []byte) []byte {
	input := make([]byte, 16+len(context))
	input[11] = constant
	binary.BigEndian.PutUint16(input[13:], uint16(n*8))
	copy(input[16:], context)
	result := make([]byte, n)
	for i := 0; i < n; i += aes.BlockSize {
		input[15]++
		block := cmac.Sum(key, input)
		copy(result[i:], block[:])
		clear(block[:])
	}
	clear(input)
	return result
}
