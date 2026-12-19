// Package uicccfg encodes and validates the parameter fields of UICC
// INSTALL commands under ETSI TS 102 226 V19.0.0 §8.2.1.3.
package uicccfg

import (
	"errors"

	"github.com/gomaja-labs/go-uicc/aid"
)

var (
	ErrParameters = errors.New("uicccfg: invalid INSTALL parameters")
	ErrExclusive  = errors.New("uicccfg: SIM parameters CA and UICC template EA are mutually exclusive")
	ErrToolkit    = errors.New("uicccfg: invalid toolkit parameters")
	ErrMSL        = errors.New("uicccfg: invalid minimum security level")
	ErrAccess     = errors.New("uicccfg: invalid access domain")
	ErrTAR        = errors.New("uicccfg: invalid TAR list")
)

type MenuItem struct {
	Position, Identifier byte
}

// Toolkit represents the common toolkit fields of CA and EA/80.
// Use TARFromAID only for the zero-length case in §8.2.1.3.2.7.
// Services and trailing additional parameters are specific to EA/80.
type Toolkit struct {
	Priority, Timers, MaxText byte
	Menu                      []MenuItem
	Channels                  byte
	MSL                       []byte
	TARs                      []aid.TAR
	TARFromAID                bool
	Services                  byte
	Additional                []byte
}

// SIM represents EF/CA per §8.2.1.3.2.1.
type SIM struct {
	Domain  []byte
	Toolkit Toolkit
}

// UICC represents the independent EA template per §8.2.1.3.2.2.
type UICC struct {
	Toolkit                *Toolkit
	ToolkitDAP             []byte
	Access, Administrative []Access
}

// Access identifies a file system, its access domain, and optional DAP.
// An empty AID denotes the shared UICC file system.
type Access struct {
	AID         aid.AID
	Domain, DAP []byte
}

// ValidateMSL checks the Minimum SPI1 coding including the reserved bits
// in TS 102 225 V19.0.0 §5.1.1. Proprietary MSL data stays opaque
// (TS 102 226 V19.0.0 §8.2.1.3.2.4).
func ValidateMSL(b []byte) error {
	if len(b) == 0 || len(b) == 2 && b[0] == 1 && b[1]&0xe0 == 0 && b[1]&3 != 3 || len(b) <= 255 && b[0] >= 0x80 && b[0] != 0xff {
		return nil
	}
	return ErrMSL
}

// AllowsSPI1 compares integrity, ciphering and counter requirements
// independently (TS 102 226 §8.2.1.3.2.4.2).
func AllowsSPI1(msl []byte, spi byte) bool {
	if len(msl) == 0 {
		return true
	}
	if ValidateMSL(msl) != nil || msl[0] != 1 {
		return false
	}
	minSPI := msl[1]
	return spi&3 >= minSPI&3 && spi&4 >= minSPI&4 && spi&0x18 >= minSPI&0x18
}

// ValidateAccessDomain checks the ADP and ADD, including the ADF-only
// Local PIN bit (TS 102 226 §8.2.1.3.2.5.1–2).
func ValidateAccessDomain(b []byte, adf bool) error {
	if len(b) == 0 || len(b) > 255 {
		return ErrAccess
	}
	switch b[0] {
	case 0, 0xff:
		if len(b) == 1 {
			return nil
		}
	case 2:
		if len(b) == 4 && b[3]&0xf0 == 0 && (adf || b[3]&8 == 0) {
			return nil
		}
	default:
		if b[0] >= 0x80 {
			return nil
		}
	}
	return ErrAccess
}

func (tk Toolkit) validate(sim bool) error {
	if tk.Priority == 0 || tk.Timers > 8 || tk.Channels > 7 || tk.Services > 8 || len(tk.Menu) > 255 || len(tk.Additional) > 255 || sim && (tk.Services != 0 || len(tk.Additional) > 0) {
		return ErrToolkit
	}
	var used [128]bool
	for _, item := range tk.Menu {
		id := item.Identifier
		if id > 127 || id != 0 && used[id] {
			return ErrToolkit
		}
		used[id] = true
	}
	if err := ValidateMSL(tk.MSL); err != nil {
		return err
	}
	if (len(tk.TARs) == 0) != tk.TARFromAID || len(tk.TARs) > 85 {
		return ErrTAR
	}
	seen := make(map[aid.TAR]bool)
	for _, tar := range tk.TARs {
		if tar > 0xffffff || seen[tar] {
			return ErrTAR
		}
		seen[tar] = true
	}
	return nil
}

// The length fields inside CA, 80, 81 and 82 are single octets,
// even where the surrounding TLV length is BER encoded.
func lv(dst, b []byte) []byte { return append(append(dst, byte(len(b))), b...) }

func (tk Toolkit) encode(sim bool) ([]byte, error) {
	if err := tk.validate(sim); err != nil {
		return nil, err
	}
	b := []byte{tk.Priority, tk.Timers, tk.MaxText, byte(len(tk.Menu))}
	for _, item := range tk.Menu {
		b = append(b, item.Position, item.Identifier)
	}
	b = lv(append(b, tk.Channels), tk.MSL)
	b = append(b, byte(3*len(tk.TARs)))
	for _, tar := range tk.TARs {
		b = append(b, byte(tar>>16), byte(tar>>8), byte(tar))
	}
	if !sim {
		b = append(append(b, tk.Services), tk.Additional...)
	}
	return b, nil
}

type octets []byte

func (b *octets) field() ([]byte, bool) {
	if len(*b) == 0 || int((*b)[0]) >= len(*b) {
		return nil, false
	}
	end := 1 + int((*b)[0])
	value := (*b)[1:end:end]
	*b = (*b)[end:]
	return value, true
}

func readToolkit(b octets, sim bool) (Toolkit, error) {
	if len(b) < 4 || len(b) < 5+int(b[3])*2 {
		return Toolkit{}, ErrToolkit
	}
	tk := Toolkit{Priority: b[0], Timers: b[1], MaxText: b[2]}
	count := int(b[3])
	b = b[4:]
	for range count {
		tk.Menu = append(tk.Menu, MenuItem{b[0], b[1]})
		b = b[2:]
	}
	tk.Channels = b[0]
	b = b[1:]
	msl, ok := b.field()
	if !ok {
		return Toolkit{}, ErrMSL
	}
	tk.MSL = msl
	tars, ok := b.field()
	if !ok || len(tars)%3 != 0 {
		return Toolkit{}, ErrTAR
	}
	tk.TARFromAID = len(tars) == 0
	for len(tars) > 0 {
		tar, err := aid.ParseTAR(tars[:3])
		if err != nil {
			return Toolkit{}, err
		}
		tk.TARs = append(tk.TARs, tar)
		tars = tars[3:]
	}
	if sim {
		if len(b) != 0 {
			return Toolkit{}, ErrToolkit
		}
	} else {
		if len(b) == 0 {
			return Toolkit{}, ErrToolkit
		}
		tk.Services, tk.Additional = b[0], b[1:]
	}
	return tk, tk.validate(sim)
}

func encodeAccess(rules []Access) ([]byte, error) {
	if len(rules) == 0 || len(rules) > 85 {
		return nil, ErrAccess
	}
	var b []byte
	seen := make(map[aid.AID]bool)
	for i, a := range rules {
		if seen[a.AID] || a.AID == "" && i != 0 || a.AID != "" && !a.AID.Valid() || len(a.DAP) > 255 {
			return nil, ErrAccess
		}
		if err := ValidateAccessDomain(a.Domain, a.AID != ""); err != nil {
			return nil, err
		}
		seen[a.AID] = true
		b = lv(lv(lv(b, a.AID.Bytes()), a.Domain), a.DAP)
		if len(b) > 255 {
			return nil, ErrAccess
		}
	}
	return b, nil
}

func readAccess(b octets) ([]Access, error) {
	if len(b) == 0 || len(b) > 255 {
		return nil, ErrAccess
	}
	var rules []Access
	for len(b) > 0 {
		id, a := b.field()
		domain, d := b.field()
		dap, p := b.field()
		if !a || !d || !p {
			return nil, ErrAccess
		}
		rules = append(rules, Access{aid.AID(id), domain, dap})
	}
	_, err := encodeAccess(rules)
	return rules, err
}
