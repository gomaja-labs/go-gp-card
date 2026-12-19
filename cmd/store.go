package cmd

import (
	"bytes"
	"encoding/binary"

	"github.com/gomaja-labs/go-uicc/apdu"
	"github.com/gomaja-labs/go-uicc/bertlv"
)

// DGI is a two-octet Data Grouping Identifier followed by its value
// (GPCS v2.3.1 §11.1.12).
type DGI struct {
	ID   uint16
	Data []byte
}

func (d DGI) MarshalBinary() ([]byte, error) {
	n := len(d.Data)
	if n > 65535 {
		return nil, apdu.ErrLength
	}
	b := binary.BigEndian.AppendUint16(nil, d.ID)
	if n < 255 {
		b = append(b, byte(n))
	} else {
		b = binary.BigEndian.AppendUint16(append(b, 0xff), uint16(n))
	}
	return append(b, d.Data...), nil
}

// ParseDGIs decodes complete objects after reassembling STORE DATA blocks.
func ParseDGIs(b []byte) ([]DGI, error) {
	if len(b) == 0 || len(b) > 65540 {
		return nil, ErrParameters
	}
	var out []DGI
	for len(b) > 0 {
		if len(b) < 3 {
			return nil, ErrParameters
		}
		id, n := binary.BigEndian.Uint16(b), int(b[2])
		b = b[3:]
		if n == 255 {
			if len(b) < 2 {
				return nil, ErrParameters
			}
			n = int(binary.BigEndian.Uint16(b))
			if n < 255 {
				return nil, ErrParameters
			}
			b = b[2:]
		}
		if n > len(b) {
			return nil, ErrParameters
		}
		out = append(out, DGI{ID: id, Data: bytes.Clone(b[:n])})
		b = b[n:]
	}
	return out, nil
}

type DataFormat byte

const (
	FormatApplication DataFormat = 0
	FormatDGI         DataFormat = 8
	FormatTLV         DataFormat = 0x10
)

type Encryption byte

const (
	Unspecified           Encryption = 0
	ApplicationEncryption Encryption = 0x20
	Encrypted             Encryption = 0x60
)

// StoreBlock is one fragment. Encryption describes the values already
// present in Data and is independent of secure messaging.
type StoreBlock struct {
	Format         DataFormat
	Encryption     Encryption
	Number         byte
	Last, Response bool
	Data           []byte
}

// StoreData encodes one fragment, which may split a DGI or TLV value
// (GPCS v2.3.1 §§11.11.2.1–3).
func StoreData(b StoreBlock) (apdu.Command, error) {
	if b.Format != FormatApplication && b.Format != FormatDGI && b.Format != FormatTLV ||
		b.Encryption != Unspecified && b.Encryption != ApplicationEncryption && b.Encryption != Encrypted ||
		len(b.Data) == 0 || len(b.Data) > 255 || b.Number == 255 && !b.Last {
		return apdu.Command{}, ErrParameters
	}
	p1 := byte(b.Format) | byte(b.Encryption)
	if b.Last {
		p1 |= 0x80
	}
	le := 0
	if b.Response {
		p1 |= 1
		le = 256
	}
	return command(0xe2, p1, b.Number, bytes.Clone(b.Data), le)
}

// StoreDGIs splits a sequence into numbered commands. Each object's tag
// and full length are transmitted together in the first fragment.
func StoreDGIs(values []DGI, limit int) ([]apdu.Command, error) {
	return storeObjects(len(values), FormatDGI, limit, func(i int) ([]byte, int, error) {
		b, err := values[i].MarshalBinary()
		return b, len(b) - len(values[i].Data), err
	})
}

// StoreTLVs splits BER objects without splitting outer tag/length fields.
func StoreTLVs(values []bertlv.TLV, limit int) ([]apdu.Command, error) {
	return storeObjects(len(values), FormatTLV, limit, func(i int) ([]byte, int, error) {
		v := values[i]
		raw, err := bertlv.MarshalWithLimits([]bertlv.TLV{v}, bertlv.Limits{MaxTotalBytes: 65535})
		if err != nil {
			return nil, 0, err
		}
		pos := 1
		if raw[0]&31 == 31 {
			for raw[pos]&128 != 0 {
				pos++
			}
			pos++
		}
		header := pos + 1
		if raw[pos]&128 != 0 {
			header += int(raw[pos] & 127)
		}
		return raw, header, nil
	})
}

func storeObjects(count int, format DataFormat, limit int, encode func(int) ([]byte, int, error)) ([]apdu.Command, error) {
	if count == 0 || limit < 1 || limit > 255 {
		return nil, ErrParameters
	}
	var blocks [][]byte
	for i := range count {
		b, h, err := encode(i)
		if err != nil {
			return nil, err
		}
		if h > limit {
			return nil, apdu.ErrLength
		}
		for len(b) > 0 {
			if len(blocks) == 0 || limit-len(blocks[len(blocks)-1]) < max(h, 1) {
				if len(blocks) == 256 {
					return nil, apdu.ErrLength
				}
				blocks = append(blocks, nil)
			}
			j := len(blocks) - 1
			n := min(len(b), limit-len(blocks[j]))
			blocks[j] = append(blocks[j], b[:n]...)
			b = b[n:]
			h = 0
		}
	}
	out := make([]apdu.Command, len(blocks))
	for i, b := range blocks {
		c, err := StoreData(StoreBlock{Number: byte(i), Format: format, Last: i == len(blocks)-1, Data: b})
		if err != nil {
			return nil, err
		}
		out[i] = c
	}
	return out, nil
}
