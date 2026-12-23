// Package registry defines GlobalPlatform life cycles, privileges and
// GET STATUS registry records. A state byte is meaningful only in context.
package registry

import "errors"

type Kind byte

const (
	ISD Kind = iota + 1
	SSD
	ELF
	Application
)

// State is the encoded life cycle (GPCS v2.3.1 §§5, 11.1.1).
type State byte

const (
	OPReady     State = 0x01
	Initialized State = 0x07
	Secured     State = 0x0f
	CardLocked  State = 0x7f
	Terminated  State = 0xff

	LogicallyDeleted State = 0x00
	Loaded           State = 0x01
	Installed        State = 0x03
	Selectable       State = 0x07
	Personalized     State = 0x0f
	Locked           State = 0x80 // Flag. The underlying application state remains in bits 1–7.
)

// ValidFor checks a reported state. SET STATUS lock requests can also
// specify the lock flag alone (GPCS §11.10.2.2).
func (s State) ValidFor(kind Kind) bool {
	switch kind {
	case ISD:
		return s == OPReady || s == Initialized || s == Secured || s == CardLocked || s == Terminated
	case ELF:
		return s == LogicallyDeleted || s == Loaded
	case SSD:
		// Table 11-5 leaves bits b4 and b3 unspecified for LOCKED.
		return s == Installed || s == Selectable || s == Personalized || s&0xf3 == 0x83
	case Application:
		return s&3 == 3 && (s&Locked != 0 || s == Installed || s&7 == Selectable)
	}
	return false
}

// Privileges holds the three octets in network order. The first octet
// includes composite security-domain codes (GPCS §11.1.2, tables 11-7–9).
type Privileges uint32

const (
	SecurityDomain            Privileges = 0x800000
	DAPVerification           Privileges = 0xc00000
	DelegatedManagement       Privileges = 0xa00000
	CardLock                  Privileges = 0x100000
	CardTerminate             Privileges = 0x080000
	CardReset                 Privileges = 0x040000
	CVMManagement             Privileges = 0x020000
	MandatedDAP               Privileges = 0xc10000
	TrustedPath               Privileges = 0x008000
	AuthorizedManagement      Privileges = 0x004000
	TokenManagement           Privileges = 0x002000 // Token Verification
	GlobalDelete              Privileges = 0x001000
	GlobalLock                Privileges = 0x000800
	GlobalRegistry            Privileges = 0x000400
	FinalApplication          Privileges = 0x000200
	GlobalService             Privileges = 0x000100
	ReceiptGeneration         Privileges = 0x000080
	CipheredLoadFileDataBlock Privileges = 0x000040
	ContactlessActivation     Privileges = 0x000020
	ContactlessSelfActivation Privileges = 0x000010
	// SelfRemoval authorizes Security Domain self-removal (GPCS review
	// v2.3.1.49 §11.1.2). A base v2.3.1 card ignores this bit. Read back
	// privileges with GET STATUS (tag C5) even after a successful grant.
	SelfRemoval Privileges = 0x000008
)

var ErrPrivileges = errors.New("registry: invalid privileges")

func (p Privileges) Has(mask Privileges) bool { return p&mask == mask }

// Validate checks combinations that can be decided without a card-wide
// registry snapshot (GPCS v2.3.1 §§6.6.1–6.6.2).
func (p Privileges) Validate() error {
	if p&^0xfffff8 != 0 || p&0x010000 != 0 && !p.Has(MandatedDAP) {
		return ErrPrivileges
	}
	if p&(0x600000|AuthorizedManagement|CipheredLoadFileDataBlock|SelfRemoval) != 0 && !p.Has(SecurityDomain) {
		return ErrPrivileges
	}
	if p.Has(DelegatedManagement) && p&(AuthorizedManagement|TokenManagement|ReceiptGeneration) != 0 {
		return ErrPrivileges
	}
	return nil
}
func (p Privileges) MarshalBinary() ([]byte, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return []byte{byte(p >> 16), byte(p >> 8), byte(p)}, nil
}

// ParsePrivileges preserves a legacy first octet without inferring the
// role-dependent defaults of §6.6.2.
func ParsePrivileges(b []byte) (Privileges, error) {
	if len(b) != 1 && len(b) != 3 {
		return 0, ErrPrivileges
	}
	p := Privileges(b[0]) << 16
	if len(b) == 3 {
		p |= Privileges(b[1])<<8 | Privileges(b[2])
	}
	return p, p.Validate()
}
