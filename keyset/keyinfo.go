// Package keyset implements GlobalPlatform key inventory, check values and
// symmetric key transport. Key version assignments are profile-specific.
package keyset

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/gomaja-labs/go-uicc/bertlv"
)

// KeyType is the component type in GPCS v2.3.1 and public review
// v2.3.1.49 §11.1.8, table 11-16.
// Unknown and proprietary values are preserved on reads.
type KeyType byte

const (
	DES                KeyType = 0x80 // Deprecated. Only double and triple length keys can be wrapped.
	PSKTLS             KeyType = 0x85
	AES                KeyType = 0x88
	SM4                KeyType = 0x89
	RSAPublicExponent  KeyType = 0xa0
	RSAPublicModulus   KeyType = 0xa1
	RSAPrivateModulus  KeyType = 0xa2
	RSAPrivateExponent KeyType = 0xa3
	RSAP               KeyType = 0xa4
	RSAQ               KeyType = 0xa5
	RSAPQ              KeyType = 0xa6
	RSADP1             KeyType = 0xa7
	RSADQ1             KeyType = 0xa8
	ECCPublic          KeyType = 0xb0
	ECCPrivate         KeyType = 0xb1
	ECCField           KeyType = 0xb2
	ECCA               KeyType = 0xb3
	ECCB               KeyType = 0xb4
	ECCG               KeyType = 0xb5
	ECCN               KeyType = 0xb6
	ECCK               KeyType = 0xb7
	SM2Public          KeyType = 0xb8
	SM2Private         KeyType = 0xb9
	ParameterReference KeyType = 0xf0
)

// KeyVersionNumber addresses a key set. Zero is a command selector.
type KeyVersionNumber byte

// Valid checks the PUT KEY range (GPCS v2.3.1 §§11.8.2.1, 11.8.2.3).
// A card may report other factory versions during INITIALIZE UPDATE.
func (v KeyVersionNumber) Valid() bool { return v >= 1 && v <= 0x7f }

type Protocol string

const (
	Unknown Protocol = ""
	SCP80   Protocol = "SCP80"
	SCP03   Protocol = "SCP03"
	SCP81   Protocol = "SCP81"
	SCP02   Protocol = "SCP02"
)

// Protocol gives the UICC profile hint for this KVN. See TS 102 225
// V19.0.0 annex A.1 for SCP80. The UICC profile reserves 0x20–0x2F
// for SCP02 and 0x70 for a token verification key, which returns Unknown.
// Always confirm the protocol in INITIALIZE UPDATE before using a channel.
func (v KeyVersionNumber) Protocol() Protocol {
	switch {
	case v >= 1 && v <= 0x0f:
		return SCP80
	case v >= 0x30 && v <= 0x3f:
		return SCP03
	case v >= 0x40 && v <= 0x4f:
		return SCP81
	case v >= 0x20 && v <= 0x2f:
		return SCP02
	default:
		return Unknown
	}
}

// Component describes one part of a key. In basic format a length of
// zero denotes at least 256 bytes. For type F0 it holds the reference.
type Component struct {
	Type   KeyType
	Length int
}

// KeyInfo is one C0 record. Usage and Access occur only in extended format.
type KeyInfo struct {
	ID            byte
	Version       KeyVersionNumber
	Components    []Component
	Extended      bool
	Usage, Access []byte
}

var ErrKeyInfo = errors.New("keyset: malformed key information")

// ParseKeyInfo decodes a complete GET DATA 00E0 response body in card order
// (GPCS v2.3.1 §11.3.3.1.1, tables 11-28 and 11-29).
func ParseKeyInfo(data []byte) ([]KeyInfo, error) {
	root, err := bertlv.ParseWithLimits(data, bertlv.Limits{MaxDepth: 2, MaxTotalBytes: 65540})
	if err != nil || len(root) != 1 || root[0].Tag != 0xe0 {
		return nil, ErrKeyInfo
	}
	seen := make(map[uint16]bool)
	out := make([]KeyInfo, 0, len(root[0].Children))
	for i, x := range root[0].Children {
		if x.Tag != 0xc0 || len(x.Value) < 4 {
			return nil, fmt.Errorf("%w at entry %d", ErrKeyInfo, i)
		}
		id := binary.BigEndian.Uint16(x.Value)
		if seen[id] {
			return nil, fmt.Errorf("%w: repeated key at entry %d", ErrKeyInfo, i)
		}
		seen[id] = true
		k := KeyInfo{ID: x.Value[0], Version: KeyVersionNumber(x.Value[1]), Extended: x.Value[2] == 0xff}
		if !k.parse(x.Value[2:]) {
			return nil, fmt.Errorf("%w at entry %d", ErrKeyInfo, i)
		}
		out = append(out, k)
	}
	return out, nil
}

// GPCS v2.4 §B.4.2 (public review v2.3.1.49) and v2.3.1 §B.4.2
// specify the F0 reference width. Bit 8 selects a second octet.
// GPCS v2.3.1 §B.4.1, cited by §11.3.3.1.1, covers curve lengths.
func referenceWidth(first byte) int { return 1 + int(first>>7) }

func (t KeyType) curveKey() bool {
	return t == ECCPublic || t == ECCPrivate || t == SM2Public || t == SM2Private
}

// GPCS public review v2.3.1.49 §§11.3.3.1.1–2. A curve key is reported
// alone or with one following reference. Individual parameters are omitted.
func componentAllowed(i int, first, kind KeyType) bool {
	if i > 0 && first.curveKey() {
		return i == 1 && kind == ParameterReference
	}
	return kind != ParameterReference && (i == 0 || !kind.curveKey())
}

func (c Component) validLength() bool {
	switch c.Type {
	case ECCPublic, SM2Public:
		// In E0 the point coding identifier 04 is excluded.
		return c.Length == 64 || c.Length == 96 || c.Length == 128 || c.Length == 132
	case ECCPrivate, SM2Private:
		return c.Length == 32 || c.Length == 48 || c.Length == 64 || c.Length == 66
	}
	return true
}

func (k *KeyInfo) parse(b []byte) bool {
	var first KeyType
	for len(b) > 0 {
		width := 1
		if k.Extended {
			if b[0] != 0xff {
				break
			}
			b = b[1:]
			width = 2
		}
		if len(b) < 2 || b[0] == 0xff {
			return false
		}
		kind := KeyType(b[0])
		if !componentAllowed(len(k.Components), first, kind) {
			return false
		}
		if len(k.Components) == 0 {
			first = kind
		}
		if kind == ParameterReference {
			width = referenceWidth(b[1])
		}
		if len(b) < 1+width {
			return false
		}
		n := int(b[1])
		if width == 2 {
			n = int(binary.BigEndian.Uint16(b[1:]))
			if kind != ParameterReference && (n == 0 || n > 0x7fff) {
				return false
			}
		}
		c := Component{kind, n}
		if !c.validLength() {
			return false
		}
		k.Components = append(k.Components, c)
		b = b[1+width:]
	}
	if !k.Extended {
		return true
	}
	// GPCS v2.3.1 table 11-29 lists lengths 0 and 1, but §11.1.9
	// defines a second usage byte. Review v2.3.1.49 table 11-29 allows 0–2.
	if len(b) < 2 || b[0] > 2 || int(b[0])+2 > len(b) {
		return false
	}
	n := int(b[0])
	if n != 0 {
		k.Usage = bytes.Clone(b[1 : n+1])
	}
	b = b[n+1:]
	if b[0] > 1 || len(b) != int(b[0])+1 {
		return false
	}
	if b[0] != 0 {
		k.Access = bytes.Clone(b[1:])
	}
	return true
}
