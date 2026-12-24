package cap

import (
	"bytes"
	"crypto/sha256"
	"errors"

	"github.com/gomaja-labs/go-uicc/aid"
	"github.com/gomaja-labs/go-uicc/bertlv"
)

var ErrLoad = errors.New("cap: invalid load file or block size")

// JCVM 3.1/3.2 §6.3, adopted by GPCS §A.1. The reference order differs
// from tag order. Descriptor is optional. Debug is never downloaded.
var order = [...]Tag{Header, Directory, Import, Applet, Class, Method, StaticField, Export, ConstantPool, RefLocation, StaticResources}

type DAP struct {
	Domain    aid.AID
	Signature []byte
}
type LoadOptions struct {
	IncludeDescriptor bool
	DAPs              []DAP
}

// LoadFileDataBlock returns the unencapsulated default load image.
func (f *File) LoadFileDataBlock() []byte { return f.image(false) }

func (f *File) imageSize(descriptor bool) int {
	n := 0
	for _, tag := range order {
		n += len(f.components[tag])
	}
	if descriptor {
		n += len(f.components[Descriptor])
	}
	return n
}

func (f *File) image(descriptor bool) []byte {
	return f.appendImage(make([]byte, 0, f.imageSize(descriptor)), descriptor)
}

func (f *File) appendImage(b []byte, descriptor bool) []byte {
	for _, tag := range order {
		b = append(b, f.components[tag]...)
	}
	if descriptor {
		b = append(b, f.components[Descriptor]...)
	}
	return b
}

// LFDBHash is the SHA-256 digest required by the corresponding DAP and
// Delegated Management profiles. GPCS v2.3.1 §C.2 excludes C4 and
// its length, and excludes all E2 DAP blocks.
func (f *File) LFDBHash() [sha256.Size]byte { return f.Hash(LoadOptions{}) }
func (f *File) Hash(opts LoadOptions) [sha256.Size]byte {
	return sha256.Sum256(f.image(opts.IncludeDescriptor))
}

// LFDB returns the default C4 TLV including its definite BER length.
func (f *File) LFDB() []byte {
	b, err := f.BuildLoadFile(LoadOptions{})
	if err != nil {
		return nil
	}
	return b
}

// BuildLoadFile places optional DAP blocks before C4 (§11.6.2.3).
// Supply signatures computed for the same IncludeDescriptor setting.
func (f *File) BuildLoadFile(opts LoadOptions) ([]byte, error) {
	if f.components[Header] == nil || len(opts.DAPs) > 255 {
		return nil, ErrLoad
	}
	var fields []bertlv.TLV
	for _, d := range opts.DAPs {
		if !d.Domain.Valid() || len(d.Signature) == 0 || len(d.Signature) > 65535 {
			return nil, ErrLoad
		}
		fields = append(fields, bertlv.TLV{Tag: 0xe2, Children: []bertlv.TLV{
			{Tag: 0x4f, Value: d.Domain.Bytes()}, {Tag: 0xc3, Value: d.Signature},
		}})
	}
	fields = append(fields, bertlv.TLV{Tag: 0xc4, Value: f.image(opts.IncludeDescriptor)})
	return bertlv.Marshal(fields)
}

// Block maps to the arguments of cmd.Load. Data never aliases the input.
type Block struct {
	Number byte
	Last   bool
	Data   []byte
}

// Blocks splits the complete default C4 object. Reserve space in the
// chosen limit for any secure channel padding and authentication tag.
func (f *File) Blocks(limit int) ([]Block, error) {
	if limit < 1 || limit > 255 || f.components[Header] == nil {
		return nil, ErrLoad
	}
	// GPCS v2.3.1 §11.6.2.3 table 11-58. A single block sequence
	// can carry at most 256*255 bytes, so C4 needs at most 82 LL LL.
	n := f.imageSize(false)
	header := []byte{0xc4, byte(n)}
	switch {
	case n >= 256:
		header = []byte{0xc4, 0x82, byte(n >> 8), byte(n)}
	case n >= 128:
		header = []byte{0xc4, 0x81, byte(n)}
	}
	if n+len(header) > 256*limit {
		return nil, ErrLoad
	}
	b := make([]byte, len(header), len(header)+n)
	copy(b, header)
	return splitOwned(f.appendImage(b, false), limit), nil
}

// Split enforces short Lc and sequential block numbers 00–FF
// (GPCS §§11.1.5, 11.6.2.2). It never wraps a block number.
func Split(data []byte, limit int) ([]Block, error) {
	if limit < 1 || limit > 255 || len(data) == 0 || len(data) > 256*limit {
		return nil, ErrLoad
	}
	return splitOwned(bytes.Clone(data), limit), nil
}

// Each block owns a disjoint capacity-limited part of the private image.
func splitOwned(b []byte, limit int) []Block {
	out := make([]Block, 0, (len(b)+limit-1)/limit)
	for len(b) > 0 {
		n := min(len(b), limit)
		out = append(out, Block{Number: byte(len(out)), Last: n == len(b), Data: b[:n:n]})
		b = b[n:]
	}
	return out
}
