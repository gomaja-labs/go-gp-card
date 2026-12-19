package cmd

import (
	"github.com/gomaja-labs/go-gp-card/registry"
	"github.com/gomaja-labs/go-uicc/aid"
	"github.com/gomaja-labs/go-uicc/apdu"
	"github.com/gomaja-labs/go-uicc/bertlv"
)

// GetDataResources requests the ISD's extended resource information
// (ETSI TS 102 226 V19.0.0 §8.2.1.7.2).
func GetDataResources() apdu.Command { return GetData(0xff21) }

// Resources contains the installed application count and free bytes
// advertised for loading into the ISD. The host supports unsigned
// quantities encoded in one through eight octets.
type Resources struct {
	InstalledApplications uint64
	FreeNonVolatile       uint64
	FreeVolatile          uint64
}

// ParseResources decodes the FF21 envelope and its ordered fields
// (TS 102 226 V19.0.0 §8.2.1.7.2, GPCS v2.3.1 §11.3.3.1.2 and
// GPCS public review v2.3.1.49 §11.3.3.1.3).
// The three bounded counters together fit one definite length octet.
func ParseResources(data []byte) (Resources, error) {
	if len(data) < 12 || len(data) > 33 || data[0] != 0xff || data[1] != 0x21 || int(data[2]) != len(data)-3 {
		return Resources{}, ErrResponse
	}
	fields, err := bertlv.Parse(data[3:])
	if err != nil || len(fields) != 3 {
		return Resources{}, ErrResponse
	}
	var values [3]uint64
	for i, field := range fields {
		if field.Tag != 0x81+bertlv.Tag(i) || len(field.Value) == 0 || len(field.Value) > 8 {
			return Resources{}, ErrResponse
		}
		for _, b := range field.Value {
			values[i] = values[i]<<8 | uint64(b)
		}
	}
	return Resources{values[0], values[1], values[2]}, nil
}

// ParseUICC additionally requires the EA registry template and the
// application menu field (which may be empty) for unprojected entries,
// per TS 102 226 V19.0.0 §§8.2.1.6.0–1.
func (q StatusQuery) ParseUICC(r apdu.Response) ([]registry.Entry, bool, error) {
	entries, more, err := q.Parse(r)
	if err != nil || len(q.Tags) > 0 {
		return entries, more, err
	}
	for _, e := range entries {
		if !e.HasUICC || e.HasPrivileges && !e.HasMenu {
			return nil, false, registry.ErrStatus
		}
	}
	return entries, more, nil
}

// StoreForbiddenLoadFiles replaces the addressed domain's restrictions
// on a third-party SD (TS 102 226 V19.0.0 §8.2.1.8). An empty list
// explicitly removes those restrictions. The caller must ensure that
// none of the listed load files belongs to the third-party SD.
func StoreForbiddenLoadFiles(thirdParty aid.AID, forbidden []aid.AID, limit int) ([]apdu.Command, error) {
	if !thirdParty.Valid() {
		return nil, aid.ErrLength
	}
	// The BE length has at most two BER octets (maximum value 255).
	// Each 4F object needs at least seven octets, including its header.
	if len(forbidden) > 255/7-1 {
		return nil, apdu.ErrLength
	}
	fields := []bertlv.TLV{{Tag: 0x4f, Value: thirdParty.Bytes()}}
	n := 2 + len(thirdParty)
	seen := make(map[aid.AID]bool)
	for _, id := range forbidden {
		if !id.Valid() {
			return nil, aid.ErrLength
		}
		if seen[id] {
			return nil, ErrParameters
		}
		seen[id] = true
		n += 2 + len(id)
		if n > 255 {
			return nil, apdu.ErrLength
		}
		fields = append(fields, bertlv.TLV{Tag: 0x4f, Value: id.Bytes()})
	}
	return StoreTLVs([]bertlv.TLV{{Tag: 0xbe, Children: fields}}, limit)
}
