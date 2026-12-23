package cmd

import (
	"bytes"

	"github.com/gomaja-labs/go-gp-card/keyset"
	"github.com/gomaja-labs/go-gp-card/registry"
	"github.com/gomaja-labs/go-gp-card/uicccfg"
	"github.com/gomaja-labs/go-uicc/aid"
	"github.com/gomaja-labs/go-uicc/apdu"
	"github.com/gomaja-labs/go-uicc/bertlv"
)

// DeleteMode selects the reach of a card content deletion (GPCS §11.2.2.2).
// ObjectOnly and Related are defined in v2.3.1 table 11-22.
type DeleteMode byte

const (
	ObjectOnly DeleteMode = 0
	Related    DeleteMode = 0x80
	// Hierarchy requests cumulative deletion (GPCS review v2.3.1.49
	// table 11-22). A base v2.3.1 card ignores this bit and sees ObjectOnly.
	Hierarchy DeleteMode = 0x40
	// SelfRemoval requests Security Domain self-removal (GPCS review v2.3.1.49
	// table 11-22). A base v2.3.1 card ignores this bit and sees ObjectOnly.
	SelfRemoval DeleteMode = 0x20
)

type DeleteRequest struct {
	AllowChaining bool
	Target        aid.AID
	Mode          DeleteMode
	Control       []bertlv.TLV
	Token         []byte
}

// Delete constructs DELETE [card content] (GPCS v2.3.1 §11.2.2.3.1).
func Delete(r DeleteRequest) (apdu.Command, error) {
	if !r.Target.Valid() || r.Mode != ObjectOnly && r.Mode != Related && r.Mode != Hierarchy && r.Mode != SelfRemoval {
		return apdu.Command{}, ErrParameters
	}
	fields := []bertlv.TLV{{Tag: 0x4f, Value: r.Target.Bytes()}}
	if r.Control != nil {
		if err := uicccfg.ValidateControl(r.Control); err != nil {
			return apdu.Command{}, err
		}
		fields = append(fields, bertlv.TLV{Tag: 0xb6, Children: r.Control})
	}
	if len(r.Token) > 0 {
		fields = append(fields, bertlv.TLV{Tag: 0x9e, Value: r.Token})
	}
	b, err := bertlv.MarshalWithLimits(fields, bertlv.Limits{MaxTotalBytes: limit(r.AllowChaining)})
	if err != nil {
		return apdu.Command{}, err
	}
	return message(0xe4, 0, byte(r.Mode), b, 256, r.AllowChaining)
}
func DeleteObject(id aid.AID) (apdu.Command, error) { return Delete(DeleteRequest{Target: id}) }
func DeletePackage(id aid.AID, related bool) (apdu.Command, error) {
	mode := ObjectOnly
	if related {
		mode = Related
	}
	return Delete(DeleteRequest{Target: id, Mode: mode})
}

// DeleteKey always sends both D0 and D2 (§11.2.2.3.2).
func DeleteKey(id byte, version keyset.KeyVersionNumber) (apdu.Command, error) {
	if id > 127 || !version.Valid() {
		return apdu.Command{}, ErrParameters
	}
	return command(0xe4, 0, 0, []byte{0xd0, 1, id, 0xd2, 1, byte(version)}, 256)
}

// DeleteKeySet addresses all keys of one version.
func DeleteKeySet(v keyset.KeyVersionNumber) (apdu.Command, error) {
	if !v.Valid() {
		return apdu.Command{}, ErrParameters
	}
	return command(0xe4, 0, 0, []byte{0xd2, 1, byte(v)}, 256)
}

// DeleteKeyID addresses one key identifier across all versions.
func DeleteKeyID(id byte) (apdu.Command, error) {
	if id > 127 {
		return apdu.Command{}, ErrParameters
	}
	return command(0xe4, 0, 0, []byte{0xd0, 1, id}, 256)
}

// SetStatus builds a case 1 or 3 command (GPCS §11.10.2).
// The caller must check current state, target ownership and privileges.
func SetStatus(scope Scope, state registry.State, id aid.AID) (apdu.Command, error) {
	switch scope {
	case Issuer:
		if id != "" || !state.ValidFor(registry.ISD) || state == registry.OPReady {
			return apdu.Command{}, ErrParameters
		}
	case Applications:
		if !id.Valid() || state != 0 && state != registry.Locked && !state.ValidFor(registry.Application) {
			return apdu.Command{}, ErrParameters
		}
	case DomainHierarchy:
		if !id.Valid() || state != 0 && state != registry.Locked {
			return apdu.Command{}, ErrParameters
		}
	default:
		return apdu.Command{}, ErrParameters
	}
	return command(0xf0, byte(scope), byte(state), id.Bytes(), 0)
}

// Load builds one LOAD block. The last possible block must be final
// (GPCS v2.3.1 §§11.6.2.1–2).
func Load(number byte, last bool, data []byte) (apdu.Command, error) {
	if len(data) == 0 || len(data) > 255 || number == 255 && !last {
		return apdu.Command{}, ErrParameters
	}
	var p1 byte
	if last {
		p1 = 0x80
	}
	return command(0xe8, p1, number, bytes.Clone(data), 256)
}
