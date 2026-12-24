package registry

import (
	"errors"
	"fmt"

	"github.com/gomaja-labs/go-uicc/aid"
	"github.com/gomaja-labs/go-uicc/bertlv"
)

var ErrStatus = errors.New("registry: malformed GET STATUS")

type MenuEntry struct {
	Position, Identifier byte
	Enabled              bool
}

// Entry is an E3 template. HasState distinguishes an absent state from
// the logically deleted state. Module and implicit selection order is kept.
type Entry struct {
	AID, LoadFile, SecurityDomain aid.AID
	State                         State
	HasState                      bool
	Privileges                    Privileges
	HasPrivileges                 bool
	Modules                       []aid.AID
	Version, ImplicitSelection    []byte
	Menu                          []MenuEntry
	HasUICC, HasMenu              bool
	Extra                         []bertlv.TLV
}

// ParseGetStatus requires the common AID and state fields in each
// unfiltered E3 template (GPCS v2.3.1 §11.4.3.1).
func ParseGetStatus(data []byte) ([]Entry, error) {
	entries, err := ParseSelected(data)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if !e.AID.Valid() || !e.HasState {
			return nil, ErrStatus
		}
	}
	return entries, nil
}

// ParseSelected also accepts projections made with tag list 5C. A card
// may omit any inapplicable field, even when explicitly requested.
func ParseSelected(data []byte) ([]Entry, error) {
	items, err := bertlv.ParseWithLimits(data, bertlv.Limits{MaxTotalBytes: 65536, MaxDepth: 12})
	if err != nil || len(items) == 0 {
		return nil, ErrStatus
	}
	entries := make([]Entry, len(items))
	for i, x := range items {
		if x.Tag != 0xe3 {
			return nil, ErrStatus
		}
		// 84 and CF can repeat, as can unrecognized proprietary tags.
		// Size the two ordered lists once per E3 (GPCS §11.4.3.1).
		modules, selections := 0, 0
		for _, v := range x.Children {
			switch v.Tag {
			case 0x84:
				modules++
			case 0xcf:
				selections++
			}
		}
		if modules != 0 {
			entries[i].Modules = make([]aid.AID, 0, modules)
		}
		if selections != 0 {
			entries[i].ImplicitSelection = make([]byte, 0, selections)
		}
		var seen [256]bool
		for _, v := range x.Children {
			switch v.Tag {
			case 0x4f, 0x9f70, 0xc5, 0xc4, 0xcc, 0xce, 0xea:
				// The seven singleton tags have distinct final octets.
				if seen[byte(v.Tag)] {
					return nil, fmt.Errorf("%w: repeated tag %X", ErrStatus, v.Tag)
				}
				seen[byte(v.Tag)] = true
			}
			if err := entries[i].read(v); err != nil {
				return nil, fmt.Errorf("%w: entry %d tag %X: %w", ErrStatus, i, v.Tag, err)
			}
		}
	}
	return entries, nil
}

func (e *Entry) read(v bertlv.TLV) error {
	var err error
	b := v.Value
	switch v.Tag {
	case 0x4f:
		e.AID, err = aid.Parse(b)
	case 0x9f70:
		if len(b) != 1 {
			return ErrStatus
		}
		e.State, e.HasState = State(b[0]), true
	case 0xc5:
		e.Privileges, err = ParsePrivileges(b)
		e.HasPrivileges = true
	case 0xcf:
		if len(b) != 1 || b[0]&0x20 != 0 || b[0]&0xc0 != 0 && b[0]&0x1f > 19 {
			return ErrStatus
		}
		e.ImplicitSelection = append(e.ImplicitSelection, b[0])
	case 0xc4:
		e.LoadFile, err = aid.Parse(b)
	case 0xcc:
		if len(b) > 0 {
			e.SecurityDomain, err = aid.Parse(b)
		}
	case 0xce:
		if len(b) == 0 {
			return ErrStatus
		}
		e.Version = b
	case 0x84:
		id, err := aid.Parse(b)
		if err != nil {
			return err
		}
		e.Modules = append(e.Modules, id)
	case 0xea:
		return e.readMenu(v)
	default:
		e.Extra = append(e.Extra, v)
	}
	return err
}

// TS 102 226 V19.0.0 §8.2.1.6.1, table 8.3.
func (e *Entry) readMenu(v bertlv.TLV) error {
	e.HasUICC = true
	for _, item := range v.Children {
		if item.Tag != 0x80 {
			e.Extra = append(e.Extra, bertlv.TLV{Tag: v.Tag, Children: []bertlv.TLV{item}})
			continue
		}
		if e.HasMenu || len(item.Value)%3 != 0 {
			return ErrStatus
		}
		e.HasMenu = true
		// TS 102 226 §§8.2.1.3.2.3 and 8.2.1.6.1. The zero request
		// on INSTALL becomes a distinct identifier in 128..255.
		var assigned [256]bool
		if len(item.Value) > 255*3 {
			return ErrStatus
		}
		if len(item.Value) != 0 {
			e.Menu = make([]MenuEntry, 0, len(item.Value)/3)
		}
		for b := item.Value; len(b) > 0; b = b[3:] {
			if b[1] == 0 || assigned[b[1]] || b[2] > 1 {
				return ErrStatus
			}
			assigned[b[1]] = true
			e.Menu = append(e.Menu, MenuEntry{b[0], b[1], b[2] != 0})
		}
	}
	return nil
}
