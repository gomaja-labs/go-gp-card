package sm

import "github.com/gomaja-labs/go-gp-card/keyset"

// Keys contains private copies, indexed by key identifier minus one.
type Keys [3][]byte

// CopyKeys validates the three-key profile before taking any copies
// (Amendment D review v1.1.2.6 §6.1 and GPCS v2.3.1 §E.3).
func CopyKeys(ks keyset.KeySet, kind keyset.KeyType) (Keys, error) {
	// INITIALIZE UPDATE uses a full octet. Zero selects the first
	// available set but cannot identify the expected set (GPCS v2.3.1
	// §E.5.1.3 and Amendment D review v1.1.2.6 §7.1.1.3).
	if ks.Version == 0 || len(ks.Keys) != 3 {
		return Keys{}, ErrConfig
	}
	var byID [3]keyset.Key
	n := ks.Keys[0].Len()
	if n == 0 || kind == keyset.DES && n != 16 {
		return Keys{}, ErrConfig
	}
	for _, k := range ks.Keys {
		if k.ID() < 1 || k.ID() > 3 || k.Type() != kind || k.Len() != n || byID[k.ID()-1].Len() != 0 {
			return Keys{}, ErrConfig
		}
		byID[k.ID()-1] = k
	}
	return Keys{byID[0].Bytes(), byID[1].Bytes(), byID[2].Bytes()}, nil
}

func (k *Keys) Zero() {
	for i := range k {
		clear(k[i])
		k[i] = nil
	}
}
