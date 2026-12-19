package keyset

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/sha1" // GP Amendment B v1.1.2 §3.8 mandates SHA-1 for the three-octet PSK check value.
	"errors"
	"fmt"

	"github.com/gomaja-labs/go-gp-card/internal/cmac"
)

var (
	ErrInvalidKey = errors.New("keyset: invalid key")
	ErrDEK        = errors.New("keyset: unsuitable data encryption key")
	ErrCheckValue = errors.New("keyset: key check value mismatch")
)

// ValidationError names the rejected field without disclosing key material.
type ValidationError struct {
	Field  string
	Reason error
}

func (e *ValidationError) Error() string { return fmt.Sprintf("%s (%s)", e.Reason, e.Field) }
func (e *ValidationError) Unwrap() error { return e.Reason }

// Key holds a PUT KEY identifier and owned key material. Copies share the
// same material, including erasure. Finish all uses before calling Zero.
type Key struct {
	id       byte
	kind     KeyType
	material *secret
}
type secret struct{ value []byte }

// NewKey takes a private copy. The caller retains responsibility for input.
func NewKey(id byte, kind KeyType, value []byte) (Key, error) {
	if id > 0x7f || !validLength(kind, len(value)) {
		return Key{}, &ValidationError{"identifier, type or length", ErrInvalidKey}
	}
	return Key{id, kind, &secret{bytes.Clone(value)}}, nil
}

func validLength(kind KeyType, n int) bool {
	switch kind {
	case AES:
		return n == 16 || n == 24 || n == 32
	case DES:
		return n == 16 || n == 24
	case PSKTLS:
		return n >= 1 && n <= 65535
	}
	return false
}

func (k Key) ID() byte      { return k.id }
func (k Key) Type() KeyType { return k.kind }
func (k Key) Len() int      { return len(k.raw()) }
func (k Key) raw() []byte {
	if k.material == nil {
		return nil
	}
	return k.material.value
}

// Bytes returns an independent copy. Clear the copy when finished.
func (k Key) Bytes() []byte  { return bytes.Clone(k.raw()) }
func (Key) String() string   { return "[REDACTED]" }
func (Key) GoString() string { return "[REDACTED]" }

// Zero erases the owned byte slice and invalidates all copies of this Key.
func (k Key) Zero() {
	if k.material != nil {
		clear(k.material.value)
		k.material.value = nil
	}
}

// KeySet is an ordered group of keys sharing a version number.
type KeySet struct {
	Version KeyVersionNumber
	Keys    []Key
}

func (KeySet) String() string   { return "[REDACTED]" }
func (KeySet) GoString() string { return "[REDACTED]" }

// Zero erases the keys and resets the set. It is safe on a nil receiver.
func (ks *KeySet) Zero() {
	if ks == nil {
		return
	}
	for _, k := range ks.Keys {
		k.Zero()
	}
	*ks = KeySet{}
}

// KCV identifies a key for provisioning checks. It is too short to
// authenticate a command. Protect the surrounding exchange separately.
type KCV [3]byte

// KCV computes the check value appropriate to the key type.
func (k Key) KCV() (KCV, error) {
	if k.Len() == 0 {
		return KCV{}, ErrInvalidKey
	}
	switch k.kind {
	case AES:
		return AESKCV(k.raw())
	case DES:
		return DESKCV(k.raw())
	case PSKTLS:
		return PSKKCV(k.raw()), nil
	}
	return KCV{}, ErrInvalidKey
}

// AESKCV encrypts sixteen 01 octets (GPCS public review v2.3.1.49 §B.8, v2.3.1 §B.6).
func AESKCV(key []byte) (KCV, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return KCV{}, &ValidationError{"AES length", ErrInvalidKey}
	}
	input := [16]byte{1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1}
	block.Encrypt(input[:], input[:])
	return KCV(input[:3]), nil
}

// DESKCV encrypts eight zero octets under a legacy two- or three-key
// triple DES key (GPCS v2.3.1 §B.6).
func DESKCV(key []byte) (KCV, error) {
	block, err := tripleDES(key)
	if err != nil {
		return KCV{}, err
	}
	var input [8]byte
	block.Encrypt(input[:], input[:])
	return KCV(input[:3]), nil
}

func tripleDES(key []byte) (cipher.Block, error) {
	if !validLength(DES, len(key)) {
		return nil, &ValidationError{"triple DES length", ErrInvalidKey}
	}
	var expanded [24]byte
	copy(expanded[:], key)
	if len(key) == 16 {
		copy(expanded[16:], key[:8])
	}
	defer clear(expanded[:])
	return des.NewTripleDESCipher(expanded[:])
}

// PSKKCV returns the first three SHA-1 octets (Amendment B v1.1.2 §3.8).
func PSKKCV(key []byte) KCV {
	hash := sha1.Sum(key)
	return KCV(hash[:3])
}

// AESCMAC computes the full 16-byte signature of GPCS v2.3.1
// §B.2.2, including NIST SP 800-38B §6.2 padding.
func (k Key) AESCMAC(input []byte) ([aes.BlockSize]byte, error) {
	if k.Type() != AES || k.Len() == 0 {
		return [aes.BlockSize]byte{}, ErrInvalidKey
	}
	b, err := aes.NewCipher(k.raw())
	if err != nil {
		return [aes.BlockSize]byte{}, err
	}
	return cmac.Sum(b, input), nil
}
