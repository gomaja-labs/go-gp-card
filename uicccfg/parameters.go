package uicccfg

import (
	"encoding/binary"
	"fmt"

	"github.com/gomaja-labs/go-uicc/bertlv"
)

// Parameters is the INSTALL parameter field. For installation, Application
// always emits C9, even for an empty value. UICC emits EA alongside EF.
// Control, when non-nil, supplies the children of control template B6.
type Parameters struct {
	Application []byte
	System      *System
	UICC        *UICC
	Control     []bertlv.TLV
}

// System represents EF. Nil memory pointers omit the corresponding
// fields. Code (C6) is valid only for load. Extra holds additional GP
// fields such as CB, CF and the contactless parameters B0.
type System struct {
	Code, Volatile, NonVolatile *uint32
	SIM                         *SIM
	Extra                       []bertlv.TLV
}

type tlv = bertlv.TLV

func primitive(tag bertlv.Tag, v []byte) tlv { return tlv{Tag: tag, Value: v} }

// GPCS v2.3.1 §11.5.2.3.7 uses the signed 16-bit boundary.
func memory(n uint32) []byte {
	if n <= 32767 {
		return binary.BigEndian.AppendUint16(nil, uint16(n))
	}
	return binary.BigEndian.AppendUint32(nil, n)
}
func readMemory(b []byte) (*uint32, error) {
	var n uint32
	switch {
	case len(b) == 2 && b[0] < 128:
		n = uint32(binary.BigEndian.Uint16(b))
	case len(b) == 4 && binary.BigEndian.Uint32(b) > 32767:
		n = binary.BigEndian.Uint32(b)
	default:
		return nil, ErrParameters
	}
	return &n, nil
}

// MarshalBinary builds the INSTALL [for install] parameters, including
// the form combined with make selectable.
func (p Parameters) MarshalBinary() ([]byte, error) { return p.encode(false) }

// MarshalLoad builds INSTALL [for load] parameters (§8.2.1.3.1).
func (p Parameters) MarshalLoad() ([]byte, error) { return p.encode(true) }

func (p Parameters) encode(load bool) ([]byte, error) {
	if load && (p.Application != nil || p.UICC != nil) {
		return nil, ErrParameters
	}
	if p.System != nil && p.System.SIM != nil && p.UICC != nil {
		return nil, ErrExclusive
	}
	var fields []tlv
	if !load {
		fields = append(fields, primitive(0xc9, p.Application))
	}
	if p.System != nil {
		sys, err := p.System.fields(load)
		if err != nil {
			return nil, err
		}
		fields = append(fields, tlv{Tag: 0xef, Children: sys})
	}
	if p.UICC != nil {
		u, err := p.UICC.fields()
		if err != nil {
			return nil, err
		}
		fields = append(fields, tlv{Tag: 0xea, Children: u})
	}
	if p.Control != nil {
		if err := ValidateControl(p.Control); err != nil {
			return nil, err
		}
		fields = append(fields, tlv{Tag: 0xb6, Children: p.Control})
	}
	return bertlv.MarshalWithLimits(fields, limits)
}

var limits = bertlv.Limits{MaxTotalBytes: 65535, MaxDepth: 6}

func (s System) fields(load bool) ([]tlv, error) {
	if load && s.SIM != nil || !load && s.Code != nil {
		return nil, ErrParameters
	}
	var out []tlv
	for i, n := range []*uint32{s.Code, s.Volatile, s.NonVolatile} {
		if n != nil {
			out = append(out, primitive(0xc6+bertlv.Tag(i), memory(*n)))
		}
	}
	if s.SIM != nil {
		if err := ValidateAccessDomain(s.SIM.Domain, false); err != nil {
			return nil, err
		}
		tk, err := s.SIM.Toolkit.encode(true)
		if err != nil {
			return nil, err
		}
		out = append(out, primitive(0xca, append(lv(nil, s.SIM.Domain), tk...)))
	}
	if err := validateExtra(s.Extra, load); err != nil {
		return nil, err
	}
	return append(out, s.Extra...), nil
}

// ValidateControl checks the shared B6 control reference template of
// GPCS v2.3.1 §11.5.2.3.7, tables 11-48–52.
func ValidateControl(fields []bertlv.TLV) error {
	seen := make(map[bertlv.Tag]bool)
	for _, x := range fields {
		if seen[x.Tag] || len(x.Value) == 0 {
			return ErrParameters
		}
		seen[x.Tag] = true
		switch x.Tag {
		case 0x42, 0x45, 0x5f20, 0x93:
		default:
			return ErrParameters
		}
	}
	return nil
}

func validateExtra(fields []tlv, load bool) error {
	seen := make(map[bertlv.Tag]bool)
	for _, x := range fields {
		if seen[x.Tag] && x.Tag != 0xcf {
			return ErrParameters
		}
		seen[x.Tag] = true
		b := x.Value
		if load {
			if x.Tag == 0xcd && len(b) == 1 || x.Tag == 0xdd && len(b) > 0 {
				continue
			}
			return ErrParameters
		}
		switch x.Tag {
		case 0xcb:
			if len(b) < 2 || len(b)%2 != 0 {
				return ErrParameters
			}
		case 0xd7, 0xd8:
			if len(b) != 2 && len(b) != 4 {
				return ErrParameters
			}
		case 0x82, 0x83:
			// Unlike quotas, cumulative grants may always occupy four
			// octets, even below 32768 (GPCS public review v2.3.1.49 §11.5.2.3.7).
			if len(b) != 4 && (len(b) != 2 || b[0] >= 0x80) {
				return ErrParameters
			}
		case 0xcf:
			if len(b) != 1 || b[0]&0x20 != 0 || b[0]&0xc0 != 0 && b[0]&31 > 19 {
				return ErrParameters
			}
		case 0xb0:
			if err := contactless(x.Children); err != nil {
				return err
			}
		default:
			return fmt.Errorf("%w: EF tag %X", ErrParameters, x.Tag)
		}
	}
	if seen[0xdd] && !seen[0xcd] {
		return ErrParameters
	}
	return nil
}

// TS 102 226 §8.2.1.3.2.8, reader types A/B and observer permission.
func contactless(children []tlv) error {
	seen := make(map[bertlv.Tag]bool)
	for _, x := range children {
		b := x.Value
		if seen[x.Tag] {
			return ErrParameters
		}
		seen[x.Tag] = true
		switch {
		case x.Tag == 0x86 && len(b) == 1:
		case x.Tag == 0x87 && len(b) >= 2 && int(b[1]) == len(b)-2:
		case x.Tag == 0x88 && len(b) == 1 && b[0] <= 1:
		default:
			return ErrParameters
		}
	}
	return nil
}

func (u UICC) fields() ([]tlv, error) {
	var out []tlv
	if u.Toolkit != nil {
		b, err := u.Toolkit.encode(false)
		if err != nil {
			return nil, err
		}
		out = append(out, primitive(0x80, b))
	}
	if u.ToolkitDAP != nil {
		if u.Toolkit == nil || len(u.ToolkitDAP) == 0 {
			return nil, ErrToolkit
		}
		out = append(out, primitive(0xc3, u.ToolkitDAP))
	}
	for i, a := range [][]Access{u.Access, u.Administrative} {
		if a == nil {
			continue
		}
		b, err := encodeAccess(a)
		if err != nil {
			return nil, err
		}
		out = append(out, primitive(0x81+bertlv.Tag(i), b))
	}
	for _, v := range out {
		// EA's immediate children have a single BER length octet
		// (TS 102 226 §8.2.1.3.2.2).
		if len(v.Value) > 127 {
			return nil, ErrParameters
		}
	}
	return out, nil
}

// Parse reads a complete install parameter field, starting with C9.
func Parse(data []byte) (Parameters, error) { return parse(data, false) }

// ParseLoad reads a complete load parameter field. An empty field is valid.
func ParseLoad(data []byte) (Parameters, error) { return parse(data, true) }

func parse(data []byte, load bool) (Parameters, error) {
	fields, err := bertlv.ParseWithLimits(data, limits)
	if err != nil {
		return Parameters{}, fmt.Errorf("%w: %w", ErrParameters, err)
	}
	var p Parameters
	if !load {
		if len(fields) == 0 || fields[0].Tag != 0xc9 {
			return Parameters{}, ErrParameters
		}
		p.Application = fields[0].Value
		fields = fields[1:]
	}
	for _, x := range fields {
		switch {
		case x.Tag == 0xef && p.System == nil && p.UICC == nil && p.Control == nil:
			p.System, err = readSystem(x.Children, load)
		case x.Tag == 0xea && !load && p.UICC == nil && p.Control == nil:
			if p.System != nil && p.System.SIM != nil {
				return Parameters{}, ErrExclusive
			}
			p.UICC, err = readUICC(x.Children)
		case x.Tag == 0xb6 && p.Control == nil:
			p.Control = append([]tlv{}, x.Children...)
			err = ValidateControl(p.Control)
		default:
			return Parameters{}, ErrParameters
		}
		if err != nil {
			return Parameters{}, err
		}
	}
	return p, nil
}

func readSystem(fields []tlv, load bool) (*System, error) {
	s := new(System)
	for _, x := range fields {
		switch x.Tag {
		case 0xc6, 0xc7, 0xc8:
			dst := []**uint32{&s.Code, &s.Volatile, &s.NonVolatile}[x.Tag-0xc6]
			if *dst != nil || x.Tag == 0xc6 && !load {
				return nil, ErrParameters
			}
			n, err := readMemory(x.Value)
			if err != nil {
				return nil, err
			}
			*dst = n
		case 0xca:
			if load || s.SIM != nil {
				return nil, ErrParameters
			}
			b := octets(x.Value)
			domain, ok := b.field()
			if !ok || ValidateAccessDomain(domain, false) != nil {
				return nil, ErrAccess
			}
			tk, err := readToolkit(b, true)
			if err != nil {
				return nil, err
			}
			s.SIM = &SIM{Domain: domain, Toolkit: tk}
		default:
			s.Extra = append(s.Extra, x)
		}
	}
	return s, validateExtra(s.Extra, load)
}
func readUICC(fields []tlv) (*UICC, error) {
	u := new(UICC)
	for _, x := range fields {
		if len(x.Value) > 127 {
			return nil, ErrParameters
		}
		switch {
		case x.Tag == 0x80 && u.Toolkit == nil:
			tk, err := readToolkit(x.Value, false)
			if err != nil {
				return nil, err
			}
			u.Toolkit = &tk
		case x.Tag == 0xc3 && u.Toolkit != nil && u.ToolkitDAP == nil && len(x.Value) > 0:
			u.ToolkitDAP = x.Value
		case x.Tag == 0x81 && u.Access == nil, x.Tag == 0x82 && u.Administrative == nil:
			rules, err := readAccess(x.Value)
			if err != nil {
				return nil, err
			}
			if x.Tag == 0x81 {
				u.Access = rules
			} else {
				u.Administrative = rules
			}
		default:
			return nil, ErrParameters
		}
	}
	return u, nil
}
