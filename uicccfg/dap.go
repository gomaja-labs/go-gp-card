package uicccfg

import (
	"github.com/gomaja-labs/go-gp-card/keyset"
	"github.com/gomaja-labs/go-uicc/aid"
)

// DAPKey identifies the AES key and associated MAC length provisioned
// for UICC parameters under TS 102 226 V19.0.0 §8.2.1.5.1.
type DAPKey struct {
	Version   keyset.KeyVersionNumber
	Key       keyset.Key
	MACLength byte
}

func (k DAPKey) sign(instance aid.AID, fields ...[]byte) ([]byte, error) {
	if !instance.Valid() {
		return nil, aid.ErrLength
	}
	if k.Version != 0x11 || k.Key.ID() != 2 || k.MACLength != 4 && k.MACLength != 8 {
		return nil, keyset.ErrInvalidKey
	}
	input := lv(nil, instance.Bytes())
	for _, field := range fields {
		input = lv(input, field)
	}
	mac, err := k.Key.AESCMAC(input)
	if err != nil {
		return nil, err
	}
	return mac[:k.MACLength:k.MACLength], nil
}

// DAP signs the EA/80 value together with the instance AID using the
// Issuer Security Domain key (TS 102 226 V19.0.0 §8.2.1.3.2.2.3).
func (tk Toolkit) DAP(instance aid.AID, k DAPKey) ([]byte, error) {
	data, err := tk.encode(false)
	if err != nil {
		return nil, err
	}
	if len(data) > 127 {
		return nil, ErrToolkit
	}
	return k.sign(instance, data)
}

// DomainDAP signs an access rule with the file system's security domain
// key (TS 102 226 V19.0.0 §8.2.1.3.2.5.3). The shared file system has a
// zero-length AID. The previous DAP is excluded.
func (a Access) DomainDAP(instance aid.AID, k DAPKey) ([]byte, error) {
	if a.AID != "" && !a.AID.Valid() {
		return nil, aid.ErrLength
	}
	if err := ValidateAccessDomain(a.Domain, a.AID != ""); err != nil {
		return nil, err
	}
	return k.sign(instance, a.AID.Bytes(), a.Domain)
}
