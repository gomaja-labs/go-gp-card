package keyset

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
)

// WrapMode identifies the secure context used for sensitive data.
type WrapMode byte

const (
	// Remote uses static DEK 03 (TS 102 226 V19.0.0 §8.2.1.5.0).
	Remote WrapMode = iota
	// TLSKeySet uses the DEK immediately following the TLS PSK
	// (Amendment B v1.1.2 §§3.3.2 and 3.8.3).
	TLSKeySet
	// LegacySession uses the S-DEK of explicitly initiated SCP02
	// (GPCS v2.3.1 §E.4.7).
	LegacySession
	// AESChannel uses the static Key-DEK of SCP03 (Amendment D review v1.1.2.6 §6.2.8).
	AESChannel
)

// DEK binds the wrapping key to the context in which it was selected.
// For TLSKeySet, set PSKID to the identifier used to open the session.
// Leave it zero in other contexts.
type DEK struct {
	Version KeyVersionNumber
	Key     Key
	Mode    WrapMode
	PSKID   byte

	// AllowLegacyMigration permits wrapping an AES key under the current
	// local SCP02 S-DEK or a shorter SCP03 Key-DEK. The new key has only
	// the protection of the old key during transfer. Set this solely on
	// the DEK copy used for the migration. Remote and TLSKeySet reject it.
	AllowLegacyMigration bool
}

func (DEK) String() string   { return "[REDACTED]" }
func (DEK) GoString() string { return "[REDACTED]" }
func (d DEK) Zero()          { d.Key.Zero() }

func (d DEK) cipherFor(kind KeyType, n int) (cipher.Block, error) {
	if !validLength(kind, n) {
		return nil, &ValidationError{"target length or type", ErrInvalidKey}
	}
	typ := d.Key.Type()
	// A local session identifies its authenticated DEK with the full
	// INITIALIZE UPDATE version. PUT KEY still limits its target to 01–7F.
	local := d.Mode == AESChannel || d.Mode == LegacySession
	if d.Version == 0 || !local && !d.Version.Valid() || !validLength(typ, d.Key.Len()) || typ != AES && typ != DES {
		return nil, &ValidationError{"DEK version, type or length", ErrDEK}
	}
	switch d.Mode {
	case Remote, LegacySession, AESChannel:
		if d.PSKID != 0 || d.Key.ID() != 3 || d.Mode == LegacySession && typ != DES || d.Mode == AESChannel && typ != AES {
			return nil, &ValidationError{"DEK identifier or algorithm", ErrDEK}
		}
	case TLSKeySet:
		// Amendment B v1.1.2 §3.3.2 associates the DEK with the active PSK,
		// which can differ from a key carried by this PUT KEY command.
		if int(d.Key.ID()) != int(d.PSKID)+1 {
			return nil, &ValidationError{"PSK DEK identifier", ErrDEK}
		}
	default:
		return nil, &ValidationError{"wrapping mode", ErrDEK}
	}
	// TS 102 226 V19.0.0 §8.2.1.5.1 mandates equal or stronger AES
	// for remote management. GPCS v2.3.1 §11.8.2.3.4 recommends the
	// same for local sessions. Enforce it on both Wrap and Unwrap.
	if d.AllowLegacyMigration && !local {
		return nil, &ValidationError{"migration requires a local session", ErrDEK}
	}
	if kind == AES && !d.AllowLegacyMigration && (typ != AES || d.Key.Len() < n) {
		return nil, &ValidationError{"DEK strength", ErrDEK}
	}
	// TS 102 226 V17.0.0 §8.2.1.5.2. Migration only affects AES targets.
	if kind == DES && typ == DES && d.Key.Len() < n {
		return nil, &ValidationError{"DEK strength", ErrDEK}
	}
	if typ == AES {
		return aes.NewCipher(d.Key.raw())
	}
	return tripleDES(d.Key.raw())
}

// Wrap returns only the encrypted key component. The enclosing PUT KEY
// field carries the unpadded length and KCV separately (GPCS §11.8.2.3.2).
func (d DEK) Wrap(k Key) ([]byte, error) {
	b, err := d.cipherFor(k.Type(), k.Len())
	if err != nil {
		return nil, err
	}
	size := b.BlockSize()
	out := make([]byte, (k.Len()+size-1)/size*size)
	copy(out, k.raw())
	// Amendment B v1.1.2 §3.8 requires random fill. TS 102 226 §8.2.1.5.1
	// permits arbitrary fill. An aligned key never gains another block.
	if k.Len() < len(out) {
		rand.Read(out[k.Len():])
	}
	d.crypt(b, out, false)
	return out, nil
}

// Unwrap verifies the KCV before releasing any plaintext. The enclosing
// protocol must separately authenticate the key attributes and ciphertext.
func (d DEK) Unwrap(id byte, kind KeyType, n int, encrypted []byte, check KCV) (Key, error) {
	b, err := d.cipherFor(kind, n)
	if err != nil {
		return Key{}, err
	}
	size := b.BlockSize()
	if id > 0x7f || len(encrypted) != (n+size-1)/size*size {
		return Key{}, &ValidationError{"identifier or ciphertext size", ErrInvalidKey}
	}
	raw := make([]byte, len(encrypted))
	defer clear(raw)
	copy(raw, encrypted)
	d.crypt(b, raw, true)
	k, err := NewKey(id, kind, raw[:n])
	if err != nil {
		return Key{}, err
	}
	got, err := k.KCV()
	if err != nil || subtle.ConstantTimeCompare(got[:], check[:]) != 1 {
		k.Zero()
		return Key{}, ErrCheckValue
	}
	return k, nil
}

func (d DEK) crypt(block cipher.Block, data []byte, decrypt bool) {
	if d.Key.Type() == DES && d.Mode != TLSKeySet {
		// Legacy UICC (TS 102 226 V17.0.0 §8.2.1.5.2) and explicit
		// SCP02 (GPCS v2.3.1 §E.4.7) use independent ECB blocks.
		transform := block.Encrypt
		if decrypt {
			transform = block.Decrypt
		}
		for len(data) > 0 {
			transform(data, data)
			data = data[block.BlockSize():]
		}
		return
	}
	iv := make([]byte, block.BlockSize())
	if decrypt {
		cipher.NewCBCDecrypter(block, iv).CryptBlocks(data, data)
	} else {
		cipher.NewCBCEncrypter(block, iv).CryptBlocks(data, data)
	}
}
