package cmd

import (
	"github.com/gomaja-labs/go-gp-card/registry"
	"github.com/gomaja-labs/go-gp-card/uicccfg"
	"github.com/gomaja-labs/go-uicc/aid"
	"github.com/gomaja-labs/go-uicc/apdu"
	"github.com/gomaja-labs/go-uicc/bertlv"
)

// LoadRequest describes INSTALL [for load]. Combined begins a combined
// load, install and make selectable operation (P1=0E, P2=01).
type LoadRequest struct {
	LoadFile, Domain aid.AID
	Hash             []byte
	Parameters       uicccfg.Parameters
	Token            []byte
	Combined         bool
	AllowChaining    bool
}

// InstallForLoad builds GPCS v2.3.1 §11.5.2.3.1. Supply the hash of
// the unencapsulated LFDB, including when a DAP is attached (§C.2).
func InstallForLoad(r LoadRequest) (apdu.Command, error) {
	if !r.LoadFile.Valid() || !optional(r.Domain) || len(r.Hash) == 0 && len(r.Token) != 0 || r.Combined && len(r.Token) > 0 {
		return apdu.Command{}, ErrParameters
	}
	switch len(r.Hash) {
	case 0, 20, 32, 48, 64:
	default:
		return apdu.Command{}, ErrParameters
	}
	params, err := r.Parameters.MarshalLoad()
	if err != nil {
		return apdu.Command{}, err
	}
	p1, p2 := byte(2), byte(0)
	if r.Combined {
		p1, p2 = 0x0e, 1
	}
	return install(r.AllowChaining, p1, p2, r.LoadFile.Bytes(), r.Domain.Bytes(), r.Hash, params, r.Token)
}

// InstallRequest describes an instance. Combined finishes a combined
// load, install and make selectable sequence (P1=0E, P2=03).
type InstallRequest struct {
	LoadFile, Module, Instance aid.AID
	Privileges                 registry.Privileges
	Parameters                 uicccfg.Parameters
	Token                      []byte
	Combined                   bool
	AllowChaining              bool
}

// InstallForInstall builds a non-selectable installation (§11.5.2.3.2).
func InstallForInstall(r InstallRequest) (apdu.Command, error) {
	if r.Combined || r.Privileges.Has(registry.CardReset) {
		return apdu.Command{}, ErrParameters
	}
	if r.Parameters.System != nil {
		for _, x := range r.Parameters.System.Extra {
			if x.Tag == 0xcf {
				return apdu.Command{}, ErrParameters
			}
		}
	}
	return r.build(4, 0)
}

// InstallForInstallAndMakeSelectable builds the combined instance command
// required by TS 102 226 V19.0.0 §8.2.1.3.0.
func InstallForInstallAndMakeSelectable(r InstallRequest) (apdu.Command, error) {
	if r.Combined {
		return r.build(0x0e, 3)
	}
	return r.build(0x0c, 0)
}

func (r InstallRequest) build(p1, p2 byte) (apdu.Command, error) {
	if !r.Instance.Valid() || !optional(r.Module) || !r.LoadFile.Valid() && (!r.Combined || r.LoadFile != "") {
		return apdu.Command{}, aid.ErrLength
	}
	priv, err := r.Privileges.MarshalBinary()
	if err != nil {
		return apdu.Command{}, err
	}
	if r.Privileges.Has(registry.SecurityDomain) {
		if _, err := bertlv.Parse(r.Parameters.Application); err != nil {
			return apdu.Command{}, err
		}
	}
	params, err := r.Parameters.MarshalBinary()
	if err != nil {
		return apdu.Command{}, err
	}
	return install(r.AllowChaining, p1, p2, r.LoadFile.Bytes(), r.Module.Bytes(), r.Instance.Bytes(), priv, params, r.Token)
}

// SelectableRequest can assign Card Reset and implicit selection.
type SelectableRequest struct {
	Instance      aid.AID
	CardReset     bool
	Implicit      []byte
	Control       []bertlv.TLV
	Token         []byte
	AllowChaining bool
}

// InstallForMakeSelectable operates on an installed instance (§11.5.2.3.3).
func InstallForMakeSelectable(r SelectableRequest) (apdu.Command, error) {
	if !r.Instance.Valid() {
		return apdu.Command{}, aid.ErrLength
	}
	var privilege registry.Privileges
	if r.CardReset {
		privilege = registry.CardReset
	}
	priv, err := privilege.MarshalBinary()
	if err != nil {
		return apdu.Command{}, err
	}
	fields, err := selection(r.Implicit)
	if err != nil {
		return apdu.Command{}, err
	}
	params, err := management(fields, r.Control)
	if err != nil {
		return apdu.Command{}, err
	}
	return install(r.AllowChaining, 8, 0, nil, nil, r.Instance.Bytes(), priv, params, r.Token)
}

type ExtraditionRequest struct {
	Domain, Target aid.AID
	Control        []bertlv.TLV
	Token          []byte
	AllowChaining  bool
}

// InstallForExtradition changes the associated security domain (§11.5.2.3.4).
func InstallForExtradition(r ExtraditionRequest) (apdu.Command, error) {
	if !r.Domain.Valid() || !r.Target.Valid() || r.Domain == r.Target {
		return apdu.Command{}, ErrParameters
	}
	params, err := management(nil, r.Control)
	if err != nil {
		return apdu.Command{}, err
	}
	return install(r.AllowChaining, 0x10, 0, r.Domain.Bytes(), nil, r.Target.Bytes(), nil, params, r.Token)
}

// RegistryRequest distinguishes omitted privileges from an explicit
// zero mask. An empty Instance targets OPEN and requires Restrict.
type RegistryRequest struct {
	Domain, Instance   aid.AID
	Privileges         *registry.Privileges
	Implicit, Services []byte
	Restrict           byte
	// Cumulative grants use tags 82 and 83 (GPCS review v2.3.1.49
	// table 11-52). Base v2.3.1 table 11-52 leaves their handling unspecified.
	CumulativeVolatile, CumulativeNonVolatile *uint32
	Control                                   []bertlv.TLV
	Token                                     []byte
	AllowChaining                             bool
}

// InstallForRegistryUpdate builds §11.5.2.3.5. Restriction bits disable
// functionality. On OPEN this change is irreversible (§11.5.2.3.7).
func InstallForRegistryUpdate(r RegistryRequest) (apdu.Command, error) {
	if !optional(r.Domain) || !optional(r.Instance) || r.Restrict > 0x7f || len(r.Services)%2 != 0 {
		return apdu.Command{}, ErrParameters
	}
	var priv []byte
	var err error
	if r.Privileges != nil {
		priv, err = r.Privileges.MarshalBinary()
		if err != nil {
			return apdu.Command{}, err
		}
	}
	var fields []bertlv.TLV
	for i, n := range []*uint32{r.CumulativeVolatile, r.CumulativeNonVolatile} {
		if n != nil {
			fields = append(fields, bertlv.TLV{Tag: 0x82 + bertlv.Tag(i), Value: []byte{byte(*n >> 24), byte(*n >> 16), byte(*n >> 8), byte(*n)}})
		}
	}
	implicit, err := selection(r.Implicit)
	if err != nil {
		return apdu.Command{}, err
	}
	fields = append(fields, implicit...)
	if len(r.Services) != 0 {
		fields = append(fields, bertlv.TLV{Tag: 0xcb, Value: r.Services})
	}
	if r.Instance == "" && (r.Restrict == 0 || r.Domain != "" || priv != nil || len(fields) != 0) {
		return apdu.Command{}, ErrParameters
	}
	if r.Restrict != 0 {
		fields = append(fields, bertlv.TLV{Tag: 0xd9, Value: []byte{r.Restrict}})
	}
	if len(fields) == 0 && priv == nil && r.Domain == "" {
		return apdu.Command{}, ErrParameters
	}
	params, err := management(fields, r.Control)
	if err != nil {
		return apdu.Command{}, err
	}
	return install(r.AllowChaining, 0x40, 0, r.Domain.Bytes(), nil, r.Instance.Bytes(), priv, params, r.Token)
}

// InstallForPersonalization starts a STORE DATA session (§11.5.2.3.6).
func InstallForPersonalization(id aid.AID) (apdu.Command, error) {
	if !id.Valid() {
		return apdu.Command{}, aid.ErrLength
	}
	return install(false, 0x20, 0, nil, nil, id.Bytes(), nil, nil, nil)
}

func optional(a aid.AID) bool { return a == "" || a.Valid() }

func selection(values []byte) ([]bertlv.TLV, error) {
	if len(values) > 255 {
		return nil, ErrParameters
	}
	var fields []bertlv.TLV
	for _, b := range values {
		if b&0x20 != 0 || b&0xc0 != 0 && b&31 > 19 {
			return nil, ErrParameters
		}
		fields = append(fields, bertlv.TLV{Tag: 0xcf, Value: []byte{b}})
	}
	return fields, nil
}

func management(fields, control []bertlv.TLV) ([]byte, error) {
	var params []bertlv.TLV
	if len(fields) != 0 {
		params = append(params, bertlv.TLV{Tag: 0xef, Children: fields})
	}
	if control != nil {
		if err := uicccfg.ValidateControl(control); err != nil {
			return nil, err
		}
		params = append(params, bertlv.TLV{Tag: 0xb6, Children: control})
	}
	return bertlv.MarshalWithLimits(params, bertlv.Limits{MaxTotalBytes: 65535})
}

func install(chaining bool, p1, p2 byte, fields ...[]byte) (apdu.Command, error) {
	var b []byte
	for _, v := range fields {
		if len(v) > limit(chaining) || len(b)+1+len(v) > limit(chaining) {
			return apdu.Command{}, apdu.ErrLength
		}
		b = append(appendLength(b, len(v)), v...)
	}
	return message(0xe6, p1, p2, b, 256, chaining)
}
