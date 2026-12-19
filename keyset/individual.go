package keyset

import (
	"encoding/binary"

	"github.com/gomaja-labs/go-uicc/bertlv"
)

// IndividualKey carries the E1 attributes. A nil Purpose indicates
// that the card supplied no purpose. Extra fields are kept for future use.
type IndividualKey struct {
	ID         byte
	Version    KeyVersionNumber
	Access     *byte
	Purpose    *uint16
	Details    []byte
	Components []Attribute
	Extra      []bertlv.TLV
}

// Attribute contains either the length in bytes or a parameter reference.
type Attribute struct {
	Type              KeyType
	Length, Reference uint16
	Extra             []bertlv.TLV
}

// ParseIndividualKey decodes the response to GET DATA 00E1.
// An E1 component has an explicit length (GPCS public review
// v2.3.1.49 §11.3.3.1.2, table 11-29b).
func ParseIndividualKey(data []byte) (IndividualKey, error) {
	root, err := bertlv.ParseOne(data)
	if err != nil || root.Tag != 0xe1 {
		return IndividualKey{}, ErrKeyInfo
	}
	var k IndividualKey
	attributes := false
	var first KeyType
	for _, x := range root.Children {
		switch x.Tag {
		case 0xb7:
			if attributes || !k.attributes(x.Children) {
				return IndividualKey{}, ErrKeyInfo
			}
			attributes = true
		case 0xb9:
			c, err := readAttribute(x.Children)
			if err != nil {
				return IndividualKey{}, err
			}
			if !componentAllowed(len(k.Components), first, c.Type) {
				return IndividualKey{}, ErrKeyInfo
			}
			if len(k.Components) == 0 {
				first = c.Type
			}
			k.Components = append(k.Components, c)
		default:
			k.Extra = append(k.Extra, x)
		}
	}
	if !attributes || len(k.Components) == 0 {
		return IndividualKey{}, ErrKeyInfo
	}
	return k, nil
}

func (k *IndividualKey) attributes(fields []bertlv.TLV) bool {
	seen := make(map[bertlv.Tag]bool)
	for _, x := range fields {
		b := x.Value
		if seen[x.Tag] {
			return false
		}
		seen[x.Tag] = true
		switch x.Tag {
		case 0x82:
			if len(b) != 1 {
				return false
			}
			k.ID = b[0]
		case 0x83:
			if len(b) != 1 {
				return false
			}
			k.Version = KeyVersionNumber(b[0])
		case 0x96:
			if len(b) != 1 {
				return false
			}
			k.Access = &b[0]
		case 0x97:
			if len(b) != 2 {
				return false
			}
			n := binary.BigEndian.Uint16(b)
			k.Purpose = &n
		case 0x98:
			if len(b) == 0 {
				return false
			}
			k.Details = b
		default:
			k.Extra = append(k.Extra, x)
		}
	}
	return seen[0x82] && seen[0x83]
}
func readAttribute(fields []bertlv.TLV) (Attribute, error) {
	var c Attribute
	var hasType, hasValue bool
	var ref bool
	for _, x := range fields {
		b := x.Value
		switch x.Tag {
		case 0x80:
			if hasType || len(b) != 1 || b[0] == 0xff {
				return Attribute{}, ErrKeyInfo
			}
			c.Type, hasType = KeyType(b[0]), true
		case 0x81, 0x85:
			if hasValue || len(b) < 1 || len(b) > 2 {
				return Attribute{}, ErrKeyInfo
			}
			hasValue, ref = true, x.Tag == 0x85
			n := uint16(b[0])
			if len(b) == 2 {
				n = binary.BigEndian.Uint16(b)
			}
			if ref {
				if referenceWidth(b[0]) != len(b) {
					return Attribute{}, ErrKeyInfo
				}
				c.Reference = n
			} else {
				c.Length = n
			}
		default:
			c.Extra = append(c.Extra, x)
		}
	}
	if !hasType || !hasValue || ref != (c.Type == ParameterReference) || !ref && c.Length == 0 {
		return Attribute{}, ErrKeyInfo
	}
	return c, nil
}
