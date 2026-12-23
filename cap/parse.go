// Package cap parses Java Card CAP archives and constructs GlobalPlatform
// load files. It checks component structure and cross-references relevant
// to loading. Bytecode verification remains a separate VM verifier step.
package cap

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"strings"
	"unicode/utf8"

	"github.com/gomaja-labs/go-uicc/aid"
)

// Host resource limits, applied before and during decompression.
const (
	MaxArchiveSize   = 4 << 20
	MaxComponentSize = 8 << 20
	MaxTotalSize     = 16 << 20
	MaxEntries       = 1024
)

var (
	ErrCAP       = errors.New("cap: invalid archive")
	ErrLimit     = errors.New("cap: resource limit exceeded")
	ErrComponent = errors.New("cap: invalid component")
)

// Tag is a Java Card VM Specification (JCVM) 3.1/3.2 §6.2 component tag.
type Tag byte

const (
	Header Tag = iota + 1
	Directory
	Applet
	Import
	ConstantPool
	Class
	Method
	StaticField
	RefLocation
	Export
	Descriptor
	Debug
	StaticResources
)

var names = [...]string{"", "Header", "Directory", "Applet", "Import", "ConstantPool", "Class", "Method", "StaticField", "RefLocation", "Export", "Descriptor", "Debug", "StaticResources"}

func (t Tag) String() string {
	if int(t) < len(names) {
		return names[t]
	}
	return fmt.Sprintf("component %02x", byte(t))
}

// Version presents major before minor. CAP headers store minor first.
type Version struct{ Major, Minor byte }
type Package struct {
	AID     aid.AID
	Version Version
	Name    string
}
type AppletInfo struct {
	AID    aid.AID
	Block  byte
	Offset uint16
}

// File owns its component data. In compact format the AID and Version
// identify the sole package. Extended files have a separate CAP identity.
// Sizes counts info bytes, excluding the tag and length.
type File struct {
	AID               aid.AID
	Version, Format   Version
	Flags             byte
	Packages, Imports []Package
	Applets           []AppletInfo
	Sizes             map[Tag]uint32
	Custom            map[Tag]aid.AID
	components        map[Tag][]byte
	resources         map[uint16][]byte
}

func (f *File) Extended() bool { return f.Flags&8 != 0 }

// Component returns an independent copy including tag and size.
func (f *File) Component(t Tag) []byte    { return bytes.Clone(f.components[t]) }
func (f *File) Resource(id uint16) []byte { return bytes.Clone(f.resources[id]) }

// Parse reads a single CAP from ZIP bytes. Files are never extracted to disk.
func Parse(data []byte) (*File, error)                     { return ParseReader(bytes.NewReader(data), int64(len(data))) }
func ParseReader(r io.ReaderAt, size int64) (*File, error) { return ParseDirectory(r, size, "") }

// ParseDirectory selects one component directory in a multi-CAP JAR.
// An empty directory selects the only CAP and rejects ambiguity.
func ParseDirectory(r io.ReaderAt, size int64, dir string) (*File, error) {
	if r == nil || size < 0 || size > MaxArchiveSize {
		return nil, fmt.Errorf("%w: %w", ErrCAP, ErrLimit)
	}
	if err := checkDirectory(r, size); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCAP, err)
	}
	z, err := zip.NewReader(r, size)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCAP, err)
	}
	if len(z.File) > MaxEntries {
		return nil, fmt.Errorf("%w: %w", ErrCAP, ErrLimit)
	}
	f := &File{components: make(map[Tag][]byte), Sizes: make(map[Tag]uint32)}
	if err = f.read(z, dir); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCAP, err)
	}
	if err = f.parse(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCAP, err)
	}
	return f, nil
}

func (f *File) read(z *zip.Reader, dir string) error {
	total := 0
	var folder string
	extensions := make(map[Tag]bool)
	for _, file := range z.File {
		name := file.Name
		if !fs.ValidPath(strings.TrimSuffix(name, "/")) || strings.ContainsAny(name, "\\\x00:") {
			return ErrComponent
		}
		if file.FileInfo().IsDir() || dir != "" && path.Dir(name) != dir {
			continue
		}
		ext := path.Ext(name)
		wide := strings.EqualFold(ext, ".capx")
		if !wide && !strings.EqualFold(ext, ".cap") {
			continue
		}
		if folder == "" {
			folder = path.Dir(name)
		}
		if path.Dir(name) != folder || !file.Mode().IsRegular() {
			return ErrComponent
		}
		raw, err := readFile(file, MaxTotalSize-total)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		total += len(raw)
		if len(raw) < 3 {
			return ErrComponent
		}
		tag := Tag(raw[0])
		if _, ok := f.components[tag]; ok || tag == 0 || tag > StaticResources && tag < 128 {
			return ErrComponent
		}
		base := strings.TrimSuffix(path.Base(name), ext)
		if tag <= StaticResources && !strings.EqualFold(base, names[tag]) {
			return fmt.Errorf("%w: tag mismatch for %s", ErrComponent, name)
		}
		if tag >= 128 {
			for _, standard := range names[1:] {
				if strings.EqualFold(base, standard) {
					return ErrComponent
				}
			}
		}
		extensions[tag] = wide
		f.components[tag] = raw
	}
	if err := f.header(); err != nil {
		return fmt.Errorf("header: %w", err)
	}
	for tag, b := range f.components {
		h := f.width(tag) + 1
		if len(b) <= h {
			return fmt.Errorf("%s: %w", tag, ErrComponent)
		}
		n := uint32(len(b) - h)
		expected, wide := n, h == 5
		if tag == Debug && !f.Extended() && n >= 65535 {
			expected, wide = 65535, true
		}
		if wide != extensions[tag] || sizeAt(b[1:], h-1) != expected {
			return fmt.Errorf("%s: %w size or extension", tag, ErrComponent)
		}
		f.Sizes[tag] = n
	}
	return nil
}

func readFile(file *zip.File, remaining int) ([]byte, error) {
	if file.UncompressedSize64 > uint64(min(remaining, MaxComponentSize)) {
		return nil, ErrLimit
	}
	r, err := file.Open()
	if err != nil {
		return nil, err
	}
	// Read through EOF for CRC verification but bound the actual output
	// independently of the size declared in the central directory.
	n := int64(file.UncompressedSize64)
	b, err := io.ReadAll(io.LimitReader(r, n+1))
	closeErr := r.Close()
	if err != nil {
		return nil, err
	}
	if int64(len(b)) != n {
		return nil, ErrComponent
	}
	return b, closeErr
}

func (f *File) width(t Tag) int {
	if t == StaticResources || f.Extended() && (t == Method || t == RefLocation || t == Descriptor || t == Debug || t >= 128) {
		return 4
	}
	return 2
}

func sizeAt(b []byte, width int) uint32 {
	if width == 4 {
		return binary.BigEndian.Uint32(b)
	}
	return uint32(binary.BigEndian.Uint16(b))
}
func (f *File) info(t Tag) []byte {
	b := f.components[t]
	if len(b) == 0 {
		return nil
	}
	return b[1+f.width(t):]
}

// Header format is always compact, including for extended CAPs (JCVM §6.4).
func (f *File) header() error {
	b := f.components[Header]
	if len(b) < 10 {
		return ErrComponent
	}
	r := cursor{b: b[3:]}
	if r.u4() != 0xdecaffed {
		return ErrComponent
	}
	f.Format = r.version()
	f.Flags = byte(r.u1())
	if f.Format.Major != 2 || f.Format.Minor < 1 || f.Format.Minor > 3 || f.Flags&0xf0 != 0 || f.Extended() && f.Format.Minor < 3 {
		return ErrComponent
	}
	base := r.pkg()
	f.AID, f.Version = base.AID, base.Version
	if f.Extended() {
		count := r.u1()
		if count == 0 {
			return ErrComponent
		}
		seen := make(map[aid.AID]bool)
		for range count {
			p := r.pkg()
			if seen[p.AID] {
				return ErrComponent
			}
			seen[p.AID] = true
			f.Packages = append(f.Packages, p)
		}
	} else {
		f.Packages = []Package{base}
	}
	if f.Format.Minor >= 2 {
		for i := range f.Packages {
			name := r.take(r.u1())
			if !utf8.Valid(name) {
				return ErrComponent
			}
			f.Packages[i].Name = string(name)
		}
	}
	return r.end()
}

// cursor records a failed read without advancing past an input boundary.
// No count or offset from an archive is used to allocate a payload.
type cursor struct {
	b   []byte
	bad bool
}

func (r *cursor) take(n int) []byte {
	if r.bad || n < 0 || n > len(r.b) {
		r.bad = true
		r.b = nil
		return nil
	}
	b := r.b[:n:n]
	r.b = r.b[n:]
	return b
}
func (r *cursor) u1() int {
	b := r.take(1)
	if b == nil {
		return 0
	}
	return int(b[0])
}
func (r *cursor) u2() int {
	b := r.take(2)
	if b == nil {
		return 0
	}
	return int(binary.BigEndian.Uint16(b))
}
func (r *cursor) u4() uint32 {
	b := r.take(4)
	if b == nil {
		return 0
	}
	return binary.BigEndian.Uint32(b)
}
func (r *cursor) size(width int) uint32 {
	if width == 4 {
		return r.u4()
	}
	return uint32(r.u2())
}
func (r *cursor) version() Version {
	minor, major := r.u1(), r.u1()
	return Version{byte(major), byte(minor)}
}
func (r *cursor) aid() aid.AID {
	id, err := aid.Parse(r.take(r.u1()))
	if err != nil {
		r.bad = true
	}
	return id
}
func (r *cursor) pkg() Package {
	v := r.version()
	return Package{AID: r.aid(), Version: v}
}
func (r *cursor) end() error {
	if r.bad || len(r.b) != 0 {
		return ErrComponent
	}
	return nil
}
