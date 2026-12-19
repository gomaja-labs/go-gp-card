package cmd

import (
	"crypto/subtle"

	"github.com/gomaja-labs/go-gp-card/keyset"
	"github.com/gomaja-labs/go-uicc/apdu"
)

// PutKeyRequest describes a single PUT KEY command. Replace is the old
// version or zero for an addition. Keys.Version is the new version.
// CommandVersion identifies the KIc/KID pair protecting a remote packet
// or the PSK version for TLSKeySet. Leave it zero for SCP02 and SCP03.
// Set AddToExisting for new identifiers in an existing key set and
// Standalone for a replacement outside any set. If Inventory is non-nil,
// it must be the full pre-operation E0 snapshot. For a long message set
// AllowChaining and pass the complete command to Transmit. Only the
// transport sets P1 bit 8 on intermediate fragments (GPCS §11.1.5.1).
type PutKeyRequest struct {
	AllowChaining             bool
	Keys                      keyset.KeySet
	DEK                       keyset.DEK
	CommandVersion, Replace   keyset.KeyVersionNumber
	AddToExisting, Standalone bool
	MACLength                 byte
	Inventory                 []keyset.KeyInfo
}

// PutKey builds GPCS v2.3.1 §11.8.2 basic-format symmetric key
// fields with KCVs. A request that fails validation emits no command.
func PutKey(r PutKeyRequest) (apdu.Command, error) {
	if err := r.validate(); err != nil {
		return apdu.Command{}, err
	}
	p2 := r.Keys.Keys[0].ID()
	if len(r.Keys.Keys) > 1 {
		p2 |= 0x80
	}
	data := []byte{byte(r.Keys.Version)}
	for _, k := range r.Keys.Keys {
		encrypted, err := r.DEK.Wrap(k)
		if err != nil {
			return apdu.Command{}, err
		}
		check, err := k.KCV()
		if err != nil {
			return apdu.Command{}, err
		}
		var field []byte
		// Amendment B v1.1.2 §3.8.1 and TS 102 226 V19.0.0 §8.2.1.5.1 require
		// the clear length even for aligned TLS PSKs and AES keys. Legacy
		// DES uses the shorter format when padding was unnecessary.
		if k.Type() != keyset.DES || len(encrypted) != k.Len() {
			field = appendLength(field, k.Len())
		}
		field = append(field, encrypted...)
		if r.needsMAC(k) {
			field = append(field, r.MACLength)
		}
		if len(field) > 65535 {
			return apdu.Command{}, invalidKey("key component length")
		}
		data = appendLength(append(data, byte(k.Type())), len(field))
		data = append(data, field...)
		data = append(data, 3, check[0], check[1], check[2])
		if len(data) > limit(r.AllowChaining) {
			return apdu.Command{}, invalidKey("PUT KEY data length")
		}
	}
	return message(0xd8, byte(r.Replace), p2, data, 256, r.AllowChaining)
}

func invalidKey(field string) error {
	return &keyset.ValidationError{Field: field, Reason: keyset.ErrInvalidKey}
}

func (r PutKeyRequest) needsMAC(k keyset.Key) bool {
	v := r.Keys.Version
	return k.Type() == keyset.AES && k.ID() == 2 && (v.Protocol() == keyset.SCP80 || v == 0x11)
}

func (r PutKeyRequest) validate() error {
	keys := r.Keys.Keys
	if len(keys) == 0 || len(keys) > 128 || !r.Keys.Version.Valid() || r.Replace > 0x7f ||
		r.AddToExisting && r.Replace != 0 || r.Standalone && (r.Replace == 0 || len(keys) != 1) {
		return invalidKey("key set or operation")
	}
	// TS 102 226 V19.0.0 §8.2.1.5.0. Renumbering uses the old set's
	// DEK. Creating a set and replacing a standalone key use the packet DEK.
	switch r.DEK.Mode {
	case keyset.Remote:
		expected := r.CommandVersion
		if r.AddToExisting {
			expected = r.Keys.Version
		} else if r.Replace != 0 && !r.Standalone {
			expected = r.Replace
		}
		if r.CommandVersion.Protocol() != keyset.SCP80 || r.DEK.Version != expected {
			return &keyset.ValidationError{Field: "remote DEK or packet version", Reason: keyset.ErrDEK}
		}
	case keyset.TLSKeySet:
		if r.CommandVersion != r.DEK.Version {
			return &keyset.ValidationError{Field: "TLS session version", Reason: keyset.ErrDEK}
		}
	case keyset.AESChannel, keyset.LegacySession:
		if r.CommandVersion != 0 {
			return &keyset.ValidationError{Field: "unexpected packet version", Reason: keyset.ErrDEK}
		}
	}
	needsMAC := false
	for i, k := range keys {
		if int(k.ID()) != int(keys[0].ID())+i || k.Len() == 0 || k.Len() > limit(r.AllowChaining) {
			return invalidKey("key length or non-sequential identifier")
		}
		if r.Keys.Version.Protocol() == keyset.SCP80 && (k.ID() < 1 || k.ID() > 3) {
			return invalidKey("SCP80 key identifier")
		}
		if r.Inventory != nil && !r.matches(k) {
			return invalidKey("inconsistent key inventory")
		}
		needsMAC = needsMAC || r.needsMAC(k)
	}
	if needsMAC && r.MACLength != 4 && r.MACLength != 8 || !needsMAC && r.MACLength != 0 {
		return invalidKey("KID MAC length")
	}
	return nil
}

// GPCS §11.8.2.3.3 forbids type/size changes and collisions.
func (r PutKeyRequest) matches(k keyset.Key) bool {
	found, existing := false, false
	for _, old := range r.Inventory {
		if old.Version == r.Keys.Version {
			existing = true
		}
		if old.ID != k.ID() {
			continue
		}
		if old.Version == r.Keys.Version && old.Version != r.Replace {
			return false
		}
		if old.Version == r.Replace {
			if len(old.Components) != 1 {
				return false
			}
			// A basic E0 encodes any length >= 256 as zero.
			// Only extended E0 provides the exact size (GPCS §11.3.3.1.1).
			component := old.Components[0]
			sameSize := component.Length == k.Len() ||
				!old.Extended && component.Length == 0 && k.Len() >= 256
			if component.Type != k.Type() || !sameSize {
				return false
			}
			found = true
		}
	}
	if r.Replace != 0 {
		return found
	}
	return r.DEK.Mode != keyset.Remote || existing == r.AddToExisting
}

// PutKeyResponse contains a version followed by unprefixed 3-byte KCVs.
type PutKeyResponse struct {
	Version keyset.KeyVersionNumber
	Checks  []keyset.KCV
}

// ParsePutKeyResponse accepts response data without SW1/SW2 for the
// symmetric types produced by PutKey (GPCS §11.8.3.1).
func ParsePutKeyResponse(data []byte) (PutKeyResponse, error) {
	if len(data) < 4 || len(data) > 1+128*3 || (len(data)-1)%3 != 0 || !keyset.KeyVersionNumber(data[0]).Valid() {
		return PutKeyResponse{}, ErrResponse
	}
	out := PutKeyResponse{Version: keyset.KeyVersionNumber(data[0])}
	for data = data[1:]; len(data) > 0; data = data[3:] {
		out.Checks = append(out.Checks, keyset.KCV(data[:3]))
	}
	return out, nil
}

// Verify compares the entire ordered response against the requested set.
func (p PutKeyResponse) Verify(keys keyset.KeySet) error {
	if p.Version != keys.Version || len(p.Checks) == 0 || len(p.Checks) != len(keys.Keys) {
		return keyset.ErrCheckValue
	}
	ok := 1
	for i, k := range keys.Keys {
		check, err := k.KCV()
		if err != nil {
			return err
		}
		ok &= subtle.ConstantTimeCompare(p.Checks[i][:], check[:])
	}
	if ok != 1 {
		return keyset.ErrCheckValue
	}
	return nil
}
