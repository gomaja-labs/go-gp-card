package cmd

import (
	"bytes"
	"encoding/binary"

	"github.com/gomaja-labs/go-gp-card/keyset"
	"github.com/gomaja-labs/go-gp-card/registry"
	"github.com/gomaja-labs/go-uicc/aid"
	"github.com/gomaja-labs/go-uicc/apdu"
	"github.com/gomaja-labs/go-uicc/bertlv"
)

// SelectISD uses the case 2 form of GPCS v2.3.1 §11.9.2.3.
// Use Select for cards requiring an explicit AID.
func SelectISD() apdu.Command { return apdu.Command{INS: 0xa4, P1: 4, Le: 256} }

// Select selects by AID on the basic channel (§11.9.2).
func Select(id aid.AID, next bool) (apdu.Command, error) {
	if !id.Valid() {
		return apdu.Command{}, aid.ErrLength
	}
	c := SelectISD()
	c.Data = id.Bytes()
	if next {
		c.P2 = 2
	}
	return c, nil
}

// FCI identifies the selected security domain (§11.9.3.1).
type FCI struct {
	AID         aid.AID
	MaxData     int
	Recognition []bertlv.TLV
	LifeCycle   []byte
	Extra       []bertlv.TLV
}

func ParseSelect(data []byte) (FCI, error) {
	root, err := bertlv.ParseOne(data)
	if err != nil || root.Tag != 0x6f {
		return FCI{}, ErrResponse
	}
	var id aid.AID
	var props []bertlv.TLV
	var f FCI
	for _, x := range root.Children {
		switch x.Tag {
		case 0x84:
			if id != "" {
				return FCI{}, ErrResponse
			}
			id, err = aid.Parse(x.Value)
			if err != nil {
				return FCI{}, ErrResponse
			}
		case 0xa5:
			if props != nil || len(x.Children) == 0 {
				return FCI{}, ErrResponse
			}
			props = x.Children
		default:
			f.Extra = append(f.Extra, x)
		}
	}
	f.AID = id
	seen := make(map[bertlv.Tag]bool)
	for _, x := range props {
		if seen[x.Tag] {
			return FCI{}, ErrResponse
		}
		switch x.Tag {
		case 0x73:
			f.Recognition = x.Children
		case 0x9f6e:
			f.LifeCycle = x.Value
		case 0x9f65:
			switch len(x.Value) {
			case 1:
				f.MaxData = int(x.Value[0])
			case 2:
				f.MaxData = int(binary.BigEndian.Uint16(x.Value))
			default:
				return FCI{}, ErrResponse
			}
		default:
			// GPCS v2.3.1 §11.9.3.1 allows additional data objects.
			// Preserve repeated proprietary objects in their wire order.
			f.Extra = append(f.Extra, x)
			continue
		}
		seen[x.Tag] = true
	}
	if !id.Valid() || f.MaxData == 0 {
		return FCI{}, ErrResponse
	}
	return f, nil
}

// GetData requests a data object (§11.3.2). For the application list
// it uses the interindustry CB instruction and required empty tag list.
// For E1 use GetDataIndividualKey with the target ID and version.
func GetData(tag uint16) apdu.Command {
	if tag == 0x2f00 {
		return apdu.Command{INS: 0xcb, P1: 0x2f, Data: []byte{0x5c, 0}, Le: 256}
	}
	return apdu.Command{CLA: 0x80, INS: 0xca, P1: byte(tag >> 8), P2: byte(tag), Le: 256}
}

// GetDataKeyInfo requests E0. Decode response data with keyset.ParseKeyInfo.
func GetDataKeyInfo() apdu.Command { return GetData(0xe0) }
func GetDataCPLC() apdu.Command    { return GetData(0x9f7f) }

// GetDataIndividualKey requests individual key attributes, including
// purpose when available (GPCS public review v2.3.1.49 §11.3.2.2).
func GetDataIndividualKey(id byte, v keyset.KeyVersionNumber) (apdu.Command, error) {
	if id > 127 || !v.Valid() {
		return apdu.Command{}, ErrParameters
	}
	c := GetData(0xe1)
	c.Data = []byte{0xd0, 1, id, 0xd2, 1, byte(v)}
	return c, nil
}

// CPLC is the deployed 42-octet Card Production Life Cycle record.
// Dates and equipment identifiers are preserved as raw, big-endian numbers.
type CPLC struct {
	ICFabricator, ICType, OperatingSystem, OSReleaseDate, OSReleaseLevel, ICFabricationDate                              uint16
	ICSerial                                                                                                             uint32
	ICBatch, ModuleFabricator, ModulePackagingDate, Manufacturer, EmbeddingDate, PrePersonalizer, PrePersonalizationDate uint16
	PrePersonalizerEquipment                                                                                             uint32
	Personalizer, PersonalizationDate                                                                                    uint16
	PersonalizerEquipment                                                                                                uint32
}

// ParseCPLC accepts either the 9F7F object or a bare value. This tag is
// a deployed GET DATA convention, outside the mandatory list in §11.3.2.1.
func ParseCPLC(b []byte) (CPLC, error) {
	if len(b) != 42 {
		v, err := bertlv.ParseOne(b)
		if err != nil || v.Tag != 0x9f7f || len(v.Value) != 42 {
			return CPLC{}, ErrResponse
		}
		b = v.Value
	}
	var c CPLC
	if _, err := binary.Decode(b, binary.BigEndian, &c); err != nil {
		return CPLC{}, err
	}
	return c, nil
}

// Scope is the reference control parameter in GET STATUS or SET STATUS.
type Scope byte

const (
	Issuer       Scope = 0x80
	Applications Scope = 0x40
	LoadFiles    Scope = 0x20
	Modules      Scope = 0x10
	// DeletedFiles selects logically deleted files with references (GPCS
	// review v2.3.1.49 table 11-33). A base v2.3.1 card ignores this bit.
	DeletedFiles Scope = 0x08
	// Open selects OPEN and requires a tag list (GPCS review v2.3.1.49
	// §11.4.2.1). A base v2.3.1 card ignores this bit.
	Open            Scope = 0x04
	DomainHierarchy Scope = 0x60 // SET STATUS
)

// StatusQuery supports a partial AID, additional search criteria and
// an optional 5C projection (GPCS v2.3.1 §11.4.2).
type StatusQuery struct {
	Scope    Scope
	Search   []byte
	Criteria []bertlv.TLV
	Tags     []bertlv.Tag
	Next     bool
}

// GetStatus requests the E3 response format. Combined upper-nibble
// scopes require card support (TS 102 226 V19.0.0 §8.2.1.6.0).
func GetStatus(q StatusQuery) (apdu.Command, error) {
	if q.Scope == 0 || q.Scope&15 != 0 && q.Scope != DeletedFiles && q.Scope != Open || q.Scope == Open && len(q.Tags) == 0 || len(q.Search) > 16 || len(q.Tags) > 255 || len(q.Criteria) > 127 {
		return apdu.Command{}, ErrParameters
	}
	fields := []bertlv.TLV{{Tag: 0x4f, Value: q.Search}}
	for _, x := range q.Criteria {
		if x.Tag == 0x4f || x.Tag == 0x5c {
			return apdu.Command{}, ErrParameters
		}
		fields = append(fields, x)
	}
	if len(q.Tags) > 0 {
		var tags []byte
		for _, tag := range q.Tags {
			// Encoding an empty object validates the tag and appends a single
			// zero length octet. The tag list carries only the tag octets.
			v, err := (bertlv.TLV{Tag: tag}).MarshalBinary()
			if err != nil {
				return apdu.Command{}, err
			}
			tags = append(tags, v[:len(v)-1]...)
		}
		fields = append(fields, bertlv.TLV{Tag: 0x5c, Value: tags})
	}
	b, err := bertlv.MarshalWithLimits(fields, bertlv.Limits{MaxTotalBytes: 255})
	if err != nil {
		return apdu.Command{}, err
	}
	p2 := byte(2)
	if q.Next {
		p2++
	}
	return command(0xf2, byte(q.Scope), p2, b, 256)
}

// ParseStatus returns whether another GET STATUS with Next is required
// (§11.4.3.2). This also accepts tag-list projections.
func ParseStatus(r apdu.Response) (entries []registry.Entry, more bool, err error) {
	more = r.SW == 0x6310
	if !more && r.SW != apdu.SWSuccess {
		return nil, false, &apdu.StatusError{SW: r.SW}
	}
	entries, err = registry.ParseSelected(r.Data)
	return entries, more && err == nil, err
}

// Parse checks the response against the original query. Without a tag
// list, validate the mandatory fields and life cycle for each requested
// kind (GPCS v2.3.1 §11.4.3.1, tables 11-36–37). A projection can
// legitimately omit the AID, privileges or state.
func (q StatusQuery) Parse(r apdu.Response) ([]registry.Entry, bool, error) {
	if _, err := GetStatus(q); err != nil {
		return nil, false, err
	}
	entries, more, err := ParseStatus(r)
	if err != nil || len(q.Tags) != 0 {
		return entries, more, err
	}
	for _, e := range entries {
		if !e.AID.Valid() || !e.HasState || !q.Scope.matches(e) {
			return nil, false, registry.ErrStatus
		}
	}
	return entries, more, nil
}

func (s Scope) matches(e registry.Entry) bool {
	// GPCS v2.3.1 §11.4.3.1, tables 11-36–37. A combined P1 may
	// return both kinds, but each unprojected E3 describes one object.
	if !e.HasPrivileges {
		if e.LoadFile != "" || len(e.ImplicitSelection) != 0 {
			return false
		}
		if s == DeletedFiles {
			return e.State == registry.LogicallyDeleted && e.SecurityDomain == "" && len(e.Modules) == 0
		}
		return s&(LoadFiles|Modules) != 0 && e.State == registry.Loaded && (len(e.Modules) == 0 || s&Modules != 0)
	}
	// CE is not limited to files here. GPCS v2.2.1 table 11-36 has one
	// list for every kind, and deployed cards return CE with applications.
	if len(e.Modules) != 0 {
		return false
	}
	// GPCS v2.3.1 §§11.1.2 and 11.4.2.1. Some application states
	// share their encoding with the card life cycle.
	if s&Issuer != 0 && e.Privileges.Has(registry.SecurityDomain) && e.State.ValidFor(registry.ISD) {
		return true
	}
	kind := registry.Application
	if e.Privileges.Has(registry.SecurityDomain) {
		kind = registry.SSD
	}
	return s&Applications != 0 && e.State.ValidFor(kind)
}

// ParseConfirmation reads an INSTALL, LOAD or DELETE confirmation
// (§§11.1.6, 11.2.3, 11.5.3, 11.6.3). A single 00 means no receipt.
// As an interoperability extension, a reassembled response may use
// canonical two-octet BER lengths for the confirmation and receipt.
func ParseConfirmation(data []byte) (*Confirmation, error) {
	if bytes.Equal(data, []byte{0}) {
		return nil, nil
	}
	if len(data) > 65536 {
		return nil, ErrResponse
	}
	body, left, ok := takeLV(data, true)
	if !ok || len(left) != 0 {
		return nil, ErrResponse
	}
	receipt, body, ok := takeLV(body, true)
	if !ok {
		return nil, ErrResponse
	}
	counter, body, ok := takeLV(body, false)
	if !ok || len(counter) != 2 {
		return nil, ErrResponse
	}
	sd, body, ok := takeLV(body, false)
	if !ok || len(sd) == 0 {
		return nil, ErrResponse
	}
	c := &Confirmation{Receipt: bytes.Clone(receipt), Counter: binary.BigEndian.Uint16(counter), UniqueData: bytes.Clone(sd)}
	for len(body) != 0 {
		v, rest, ok := takeLV(body, false)
		if !ok || len(c.TokenFields) == 2 {
			return nil, ErrResponse
		}
		c.TokenFields = append(c.TokenFields, bytes.Clone(v))
		body = rest
	}
	return c, nil
}

// Confirmation leaves optional token fields in wire order. A lone field
// needs the request context to distinguish a token ID from its digest.
type Confirmation struct {
	Receipt     []byte
	Counter     uint16
	UniqueData  []byte
	TokenFields [][]byte
}

func takeLV(data []byte, ber bool) (value, rest []byte, ok bool) {
	if len(data) == 0 {
		return nil, nil, false
	}
	n := int(data[0])
	data = data[1:]
	if ber && n >= 128 {
		switch {
		case n == 0x81 && len(data) >= 1 && data[0] >= 128:
			n = int(data[0])
			data = data[1:]
		case n == 0x82 && len(data) >= 2 && data[0] != 0:
			n = int(binary.BigEndian.Uint16(data))
			data = data[2:]
		default:
			return nil, nil, false
		}
	}
	if n > len(data) {
		return nil, nil, false
	}
	return data[:n], data[n:], true
}
