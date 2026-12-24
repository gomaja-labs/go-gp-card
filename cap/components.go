package cap

import (
	"bytes"
	"encoding/binary"
	"fmt"

	"github.com/gomaja-labs/go-uicc/aid"
)

// layout holds directory constraints only while the archive is being read.
type layout struct {
	*File
	image, arrays, arrayBytes, imports, applets, blockCount int
	poolCount                                               int
	blocks                                                  [][]byte
	classes                                                 map[int]classInfo
	appletPackages                                          [256]bool
	exportFields                                            map[int]fieldInfo
	methods                                                 map[location]methodInfo
	types                                                   map[int][]byte
	constants                                               []byte
	typeRefs                                                []int
}
type location struct{ block, offset int }
type classInfo struct {
	pkg, token                               int
	isInterface, shareable, public, abstract bool
}
type fieldInfo struct{ owner, token int }
type methodInfo struct {
	flags, handlers, nargs       byte
	signature, end, owner, token int
}

// JCVM 3.2 §§6.14.3–4, tables 6-18 and 6-20.
const (
	accPublic    = 0x01
	accProtected = 0x04
	accStatic    = 0x08
	accFinal     = 0x10
	accAbstract  = 0x40
	accInit      = 0x80
)

func externallyVisible(flags byte) bool {
	access := flags & 7
	return access == accPublic || access == accProtected
}

func (f *File) parse() error {
	p := layout{File: f, blockCount: 1, classes: make(map[int]classInfo), methods: make(map[location]methodInfo)}
	for _, step := range []struct {
		tag   Tag
		parse func(*cursor) error
	}{
		{Directory, p.directory}, {Import, p.importTable}, {ConstantPool, p.pool},
		{Class, p.classTable}, {Method, p.methodBlocks}, {StaticField, p.staticFields},
		{RefLocation, p.references}, {Descriptor, p.descriptors}, {Applet, p.appletTable},
		{Export, p.exports}, {Debug, p.debug}, {StaticResources, p.staticResources},
	} {
		if step.tag != Directory && f.components[step.tag] == nil {
			continue
		}
		r := cursor{b: f.info(step.tag)}
		if err := step.parse(&r); err != nil {
			return fmt.Errorf("%s: %w", step.tag, err)
		}
		if err := r.end(); err != nil {
			return fmt.Errorf("%s: %w (size)", step.tag, err)
		}
	}
	return nil
}

// JCVM §6.5. Directory sizes omit each component's tag and size field.
func (p *layout) directory(r *cursor) error {
	last := Descriptor + Tag(p.Format.Minor-1)
	for t := Header; t <= StaticResources; t++ {
		var n uint32
		if t <= last {
			n = r.size(p.width(t))
		}
		actual := p.Sizes[t]
		if t == Debug && !p.Extended() && actual >= 65535 {
			actual = 65535
		}
		if n != actual {
			return fmt.Errorf("%w: %s declared %d, actual %d", ErrComponent, t, n, actual)
		}
		required := t != Applet && t != Export && t != Debug && t != StaticResources
		if required && n == 0 {
			return fmt.Errorf("%w: missing %s", ErrComponent, t)
		}
	}
	if (p.Flags&2 != 0) != (p.Sizes[Export] != 0) || (p.Flags&4 != 0) != (p.Sizes[Applet] != 0) {
		return ErrComponent
	}
	p.image, p.arrays, p.arrayBytes = r.u2(), r.u2(), r.u2()
	p.imports, p.applets = r.u1(), r.u1()
	if (p.applets > 0) != (p.Sizes[Applet] != 0) {
		return ErrComponent
	}
	if p.Extended() {
		p.blockCount = r.u1()
		if p.blockCount < 1 || p.blockCount > 127 {
			return ErrComponent
		}
	}
	count := r.u1()
	if count > 127 {
		return ErrComponent
	}
	p.Custom = make(map[Tag]aid.AID)
	for range count {
		t := Tag(r.u1())
		n := r.size(p.width(t))
		if t < 128 || p.Custom[t] != "" || n == 0 || p.Sizes[t] != n {
			return ErrComponent
		}
		p.Custom[t] = r.aid()
	}
	for t := range p.components {
		if t >= 128 && p.Custom[t] == "" {
			return ErrComponent
		}
	}
	return nil
}

// JCVM §6.6. An install offset must identify a static method.
func (p *layout) appletTable(r *cursor) error {
	count := r.u1()
	if count == 0 || count != p.applets {
		return ErrComponent
	}
	seen := make(map[aid.AID]bool)
	for range count {
		id := r.aid()
		if seen[id] || id.RID() != p.AID.RID() {
			return ErrComponent
		}
		seen[id] = true
		loc := p.location(r)
		// Applet.install(byte[],short,byte) is public static and consumes
		// three words (Java Card API 3.2, JCVM §§6.6, 6.9.1, 6.10.4, 6.14.4).
		m := p.methods[loc]
		if m.flags&^accFinal != accPublic|accStatic || m.nargs != 3 || !bytes.Equal(p.types[m.signature], []byte{4, 0xb4, 0x31}) {
			return fmt.Errorf("%w: install method", ErrComponent)
		}
		// JCVM 3.2 §1.2: only concrete classes declaring install define an applet package.
		if owner := p.classes[m.owner]; !owner.abstract {
			p.appletPackages[owner.pkg] = true
		}
		p.Applets = append(p.Applets, AppletInfo{id, byte(loc.block), uint16(loc.offset)})
	}
	return nil
}

// JCVM §6.7. Imports cannot shadow a package defined by this CAP.
func (p *layout) importTable(r *cursor) error {
	count := r.u1()
	if count != p.imports || count > 128 {
		return ErrComponent
	}
	seen := make(map[aid.AID]bool)
	for _, pkg := range p.Packages {
		seen[pkg.AID] = true
	}
	for range count {
		pkg := r.pkg()
		if seen[pkg.AID] {
			return ErrComponent
		}
		seen[pkg.AID] = true
		p.Imports = append(p.Imports, pkg)
	}
	return nil
}

// JCVM §6.8. Each constant pool entry comprises one tag and three bytes.
func (p *layout) pool(r *cursor) error {
	p.poolCount = r.u2()
	if len(r.b) != 4*p.poolCount {
		return ErrComponent
	}
	p.constants = r.b
	for range p.poolCount {
		tag := r.u1()
		v := r.take(3)
		if tag < 1 || tag > 6 || tag == 1 && v[2] != 0 {
			return ErrComponent
		}
		if v[0]&128 != 0 && int(v[0]&127) >= p.imports {
			return ErrComponent
		}
	}
	return nil
}

// JCVM 3.1/3.2 §6.9.1. A reference consumes four more nibbles
// for its class_ref. An odd nibble count leaves a zero low nibble.
func signatures(b []byte, base int) (map[int][]byte, error) {
	r := cursor{b: b}
	offsets := make(map[int][]byte)
	for len(r.b) > 0 {
		start := r.b
		n := r.u1()
		data := r.take((n + 1) / 2)
		if n == 0 || r.bad || n%2 != 0 && data[len(data)-1]&15 != 0 {
			return nil, ErrComponent
		}
		for i := 0; i < n; i++ {
			v := data[i/2] >> 4
			if i%2 == 1 {
				v = data[i/2] & 15
			}
			switch v {
			case 1:
				if i+1 != n {
					return nil, ErrComponent
				}
			case 2, 3, 4, 5, 10, 11, 12, 13:
			case 6, 14:
				i += 4
				if i >= n {
					return nil, ErrComponent
				}
			default:
				return nil, ErrComponent
			}
		}
		off := base + len(b) - len(start)
		if off <= 65535 {
			offsets[off] = start[:1+len(data)]
		}
	}
	return offsets, r.end()
}

// JCVM §6.9. Interface and class records share the first packed octet.
func (p *layout) classTable(r *cursor) error {
	length := len(r.b)
	if p.Format.Minor >= 2 {
		if _, err := signatures(r.take(r.u2()), 0); err != nil {
			return err
		}
	}
	width := 2
	if p.Extended() {
		width = 3
	}
	for len(r.b) > 0 {
		off := length - len(r.b)
		flags := r.u1()
		n := flags & 15
		remote := flags&0x20 != 0
		isInterface := flags&0x80 != 0
		if flags&0x10 != 0 || remote && (p.Format.Minor < 2 || !p.Extended() && p.Packages[0].Name == "") || isInterface && n == 15 {
			return ErrComponent
		}
		p.classes[off] = classInfo{isInterface: isInterface, shareable: flags&0x40 != 0}
		if isInterface {
			r.take(2 * n)
			if remote {
				r.take(r.u1())
			}
			continue
		}
		r.take(5) // superclass, instance size, first reference, reference count
		base, public := r.u1(), r.u1()
		r.u1()
		private := r.u1()
		r.take((public + private) * width)
		for range n {
			r.take(2)
			r.take(r.u1())
		}
		if remote {
			r.take(5 * r.u1())
			r.take(r.u1())
			r.take(r.u1())
			r.take(2 * r.u1())
		}
		if p.Format.Minor >= 3 {
			r.take(base + public + 1)
		}
	}
	return nil
}

func (p *layout) location(r *cursor) location {
	var loc location
	if p.Extended() {
		loc.block = r.u1()
	}
	loc.offset = r.u2()
	return loc
}

// JCVM §6.10. A method block starts with its exception table. Method
// offsets and bytecode extents are supplied separately by Descriptor.
func (p *layout) methodBlocks(r *cursor) error {
	b := r.b
	if p.Extended() {
		if r.u1() != p.blockCount {
			return ErrComponent
		}
		offset := 1 + 4*p.blockCount
		for i := range p.blockCount {
			pos := r.u4()
			if pos >= uint32(len(b)) || i == 0 && int(pos) != offset || i != 0 && int(pos) <= offset {
				return ErrComponent
			}
			if i != 0 {
				p.blocks = append(p.blocks, b[offset:pos])
			}
			offset = int(pos)
		}
		b = b[offset:]
	}
	p.blocks = append(p.blocks, b)
	r.take(len(r.b))
	for _, block := range p.blocks {
		if err := p.exceptionTable(block); err != nil {
			return err
		}
	}
	return nil
}

// JCVM 3.2 §§6.10.1–3. Handler offsets are nondecreasing. The stop
// bit marks a range that intersects no succeeding range in the block.
func (p *layout) exceptionTable(block []byte) error {
	if len(block) == 0 || len(block) > 65535 || len(block) < 1+int(block[0])*8 {
		return ErrComponent
	}
	type interval struct{ start, end int }
	var ranges [255]interval
	next := len(block) - 1
	for i := int(block[0]) - 1; i >= 0; i-- {
		h := block[1+i*8:]
		start := int(binary.BigEndian.Uint16(h))
		n := binary.BigEndian.Uint16(h[2:])
		end := start + int(n&0x7fff)
		target := int(binary.BigEndian.Uint16(h[4:]))
		catch := int(binary.BigEndian.Uint16(h[6:]))
		if end <= start || end > len(block) || target > next ||
			catch != 0 && (catch >= p.poolCount || p.constants[4*catch] != 1) {
			return ErrComponent
		}
		stop := true
		for _, other := range ranges[i+1 : block[0]] {
			if start < other.end && other.start < end {
				stop = false
				break
			}
		}
		if stop != (n&0x8000 != 0) {
			return ErrComponent
		}
		ranges[i] = interval{start, end}
		next = target
	}
	return nil
}

// JCVM §6.11. The static image excludes array initializer bytes.
func (p *layout) staticFields(r *cursor) error {
	image, refs, count := r.u2(), r.u2(), r.u2()
	if image != p.image || count != p.arrays || count > refs {
		return ErrComponent
	}
	size := 0
	for range count {
		typ, n := r.u1(), r.u2()
		if typ < 2 || typ > 5 || typ == 4 && n%2 != 0 || typ == 5 && n%4 != 0 {
			return ErrComponent
		}
		size += n
		r.take(n)
	}
	zeros, values := r.u2(), r.u2()
	if size != p.arrayBytes || image != 2*refs+zeros+values {
		return ErrComponent
	}
	r.take(values)
	return nil
}

// JCVM §6.12. FF extends an offset and must be followed by a remainder.
func (p *layout) references(r *cursor) error {
	if p.Extended() && r.u1() != len(p.blocks) {
		return ErrComponent
	}
	for _, block := range p.blocks {
		for width := 1; width <= 2; width++ {
			offsets := r.take(r.u2())
			if len(offsets) > 0 && offsets[len(offsets)-1] == 255 {
				return ErrComponent
			}
			pos := 0
			for _, delta := range offsets {
				pos += int(delta)
				if pos+width > len(block) {
					return ErrComponent
				}
				if delta == 255 {
					continue
				}
				n := int(block[pos])
				if width == 2 {
					n = int(binary.BigEndian.Uint16(block[pos:]))
				}
				if n >= p.poolCount {
					return ErrComponent
				}
			}
		}
	}
	return nil
}

// JCVM 3.2 §6.13. Export tables follow Header package order. Only
// public shareable interfaces can be exported from an applet package.
// Each class, field and method index is its external token (§§4.3.7.2–4).
func (p *layout) exports(r *cursor) error {
	count := 1
	if p.Extended() {
		count = r.u1()
		if count < 1 || count != len(p.Packages) {
			return ErrComponent
		}
	}
	for pkg := range count {
		classes := r.u1()
		if classes == 0 {
			return ErrComponent
		}
		for token := range classes {
			off := r.u2()
			class, ok := p.classes[off]
			if !ok || !class.public || class.token != token || class.pkg != pkg ||
				p.appletPackages[pkg] && (!class.isInterface || !class.shareable) {
				return ErrComponent
			}
			fields, methods := r.u1(), r.u1()
			if class.isInterface && fields+methods != 0 {
				return ErrComponent
			}
			for i := range fields {
				field, ok := p.exportFields[r.u2()]
				if !ok || field.owner != off || field.token != i {
					return ErrComponent
				}
			}
			for i := range methods {
				m, ok := p.methods[p.location(r)]
				// Public or protected static methods and constructors only.
				kind := m.flags & (accStatic | accInit)
				if !ok || m.owner != off || m.token != i || m.flags&accAbstract != 0 ||
					!externallyVisible(m.flags) || kind != accStatic && kind != accInit {
					return ErrComponent
				}
			}
		}
	}
	return nil
}
