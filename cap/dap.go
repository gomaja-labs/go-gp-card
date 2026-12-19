package cap

import (
	"crypto"
	"crypto/sha512"
	"crypto/subtle"

	"github.com/gomaja-labs/go-gp-card/keyset"
	"github.com/gomaja-labs/go-uicc/aid"
)

// Digest hashes the image selected by opts before encapsulation. Choose
// the strongest requirement of all DAP and token mechanisms used for the
// load (GPCS v2.3.1 §C.2, table C-3).
func (f *File) Digest(algorithm crypto.Hash, opts LoadOptions) ([]byte, error) {
	if f.components[Header] == nil {
		return nil, ErrLoad
	}
	switch algorithm {
	case crypto.SHA256:
		hash := f.Hash(opts)
		return hash[:], nil
	case crypto.SHA384:
		hash := sha512.Sum384(f.image(opts.IncludeDescriptor))
		return hash[:], nil
	case crypto.SHA512:
		hash := sha512.Sum512(f.image(opts.IncludeDescriptor))
		return hash[:], nil
	}
	return nil, ErrLoad
}

// NewAESDAP computes a full 16-octet AES-CMAC over a SHA-2 LFDBH
// (GPCS v2.3.1 §§B.2.2, C.2–3, TS 102 226 V19.0.0 §8.2.1.4).
// Pass the very same digest to INSTALL [for load].
func NewAESDAP(domain aid.AID, key keyset.Key, digest []byte) (DAP, error) {
	if !domain.Valid() || key.Type() != keyset.AES || len(digest) < 2*key.Len() ||
		len(digest) != 32 && len(digest) != 48 && len(digest) != 64 {
		return DAP{}, ErrLoad
	}
	tag, err := key.AESCMAC(digest)
	if err != nil {
		return DAP{}, err
	}
	return DAP{Domain: domain, Signature: tag[:]}, nil
}

// VerifyAES authenticates the load file digest with the supplied DAP key.
// The caller selects the key by Domain. The domain AID is outside the MAC.
func (d DAP) VerifyAES(key keyset.Key, digest []byte) bool {
	expected, err := NewAESDAP(d.Domain, key, digest)
	return err == nil && subtle.ConstantTimeCompare(d.Signature, expected.Signature) == 1
}
