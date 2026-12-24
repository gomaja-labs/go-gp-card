package cap

import (
	"encoding/binary"
	"unicode/utf8"
)

// JCVM 3.1/3.2 §6.14. Descriptor records link the class table to the
// method blocks, exception handlers and constant pool.
func (p *layout) descriptors(r *cursor) error {
	count := 1
	if p.Extended() {
		count = r.u1()
		// Header lists public packages only. Private descriptors follow them.
		if count < len(p.Packages) {
			return ErrComponent
		}
	}
	seen := make(map[int]bool)
	for pkg := range count {
		classes := r.u1()
		for range classes {
			token := r.u1()
			flags, off := r.u1(), r.u2()
			class, ok := p.classes[off]
			if !ok || flags&^0xd1 != 0 || seen[off] || class.isInterface != (flags&0x40 != 0) {
				return ErrComponent
			}
			seen[off] = true
			class.pkg, class.token, class.public, class.abstract = pkg, token, flags&accPublic != 0, flags&0x80 != 0
			p.classes[off] = class
			interfaces, fields, methods := r.u1(), r.u2(), r.u2()
			// JCVM 3.2 §6.14.2. Interface descriptors do not declare
			// implemented interfaces; static final constant fields may appear.
			if class.isInterface && interfaces != 0 {
				return ErrComponent
			}
			r.take(interfaces * 2)
			for range fields {
				token, flags := r.u1(), byte(r.u1())
				if flags&^0x1f != 0 {
					return ErrComponent
				}
				ref := r.take(3)
				typ := r.u2()
				if r.bad {
					return ErrComponent
				}
				// JCVM §§6.8.3, 6.13 and 6.14.3. Match exports to
				// internal field starts, not arbitrary static image bytes.
				if flags&accStatic != 0 && externallyVisible(flags) {
					pos := int(binary.BigEndian.Uint16(ref[1:]))
					if _, exists := p.exportFields[pos]; exists || ref[0] != 0 || pos >= p.image {
						return ErrComponent
					}
					if p.exportFields == nil {
						p.exportFields = make(map[int]fieldInfo)
					}
					p.exportFields[pos] = fieldInfo{off, token}
				}
				if typ&0x8000 != 0 {
					if typ < 0x8002 || typ > 0x8005 {
						return ErrComponent
					}
				} else {
					p.typeRefs = append(p.typeRefs, typ)
				}
			}
			for range methods {
				if err := p.descriptor(r, off, class.isInterface); err != nil {
					return err
				}
			}
		}
	}
	if len(seen) != len(p.classes) || r.u2() != p.poolCount {
		return ErrComponent
	}
	for i := range p.poolCount {
		off := r.u2()
		if p.constants[4*i] == 1 {
			if off != 65535 {
				return ErrComponent
			}
		} else {
			p.typeRefs = append(p.typeRefs, off)
		}
	}
	var err error
	p.types, err = signatures(r.take(len(r.b)), 2+2*p.poolCount)
	if err != nil {
		return err
	}
	for _, off := range p.typeRefs {
		if p.types[off] == nil {
			return ErrComponent
		}
	}
	return p.links()
}

func (p *layout) descriptor(r *cursor, owner int, isInterface bool) error {
	token := r.u1()
	flags := byte(r.u1())
	loc := p.location(r)
	typ := r.u2()
	p.typeRefs = append(p.typeRefs, typ)
	n, handlers, first := r.u2(), r.u2(), r.u2()
	if r.bad || flags&0x20 != 0 || handlers == 0 && first != 0 || loc.block >= len(p.blocks) {
		return ErrComponent
	}
	if isInterface {
		if loc.block != 0 || loc.offset != 0 || n != 0 || handlers != 0 {
			return ErrComponent
		}
		return nil
	}
	b := p.blocks[loc.block]
	table := int(b[0])
	if loc.offset < 1+8*table || loc.offset >= len(b) || handlers+first > table {
		return ErrComponent
	}
	hdr := b[loc.offset]
	size := 2
	if hdr&0x80 != 0 {
		if hdr&15 != 0 {
			return ErrComponent
		}
		size = 4
	}
	if hdr&0x30 != 0 || hdr&0x40 != flags&0x40 || hdr&0x40 != 0 && n != 0 || loc.offset+size+n > len(b) {
		return ErrComponent
	}
	if _, exists := p.methods[loc]; exists {
		return ErrComponent
	}
	end := loc.offset + size + n
	for i := first; i < first+handlers; i++ {
		h := b[1+i*8:]
		start := int(binary.BigEndian.Uint16(h))
		length := int(binary.BigEndian.Uint16(h[2:]) & 0x7fff)
		target := int(binary.BigEndian.Uint16(h[4:]))
		if start < loc.offset+size || start+length > end || target < loc.offset+size || target >= end {
			return ErrComponent
		}
	}
	// JCVM 3.2 §6.10.4 stores nargs in a nibble or a full byte.
	nargs := b[loc.offset+1] >> 4
	if size == 4 {
		nargs = b[loc.offset+2]
	}
	p.methods[loc] = methodInfo{flags: flags, handlers: byte(handlers), nargs: nargs, signature: typ, end: end, owner: owner, token: token}
	return nil
}

// Link internal references only after the descriptors identify every
// method start. The method bodies partition the bytes after the handlers
// (JCVM §§6.8.1–3, 6.10 and 6.14).
func (p *layout) links() error {
	visited := 0
	for i, b := range p.blocks {
		handlers := 0
		for off := 1 + 8*int(b[0]); off < len(b); {
			m, ok := p.methods[location{i, off}]
			if !ok {
				return ErrComponent
			}
			visited++
			handlers += int(m.handlers)
			off = m.end
		}
		// Each handler belongs to one disjoint bytecode range checked
		// above. The descriptor counts must cover the entire table.
		if handlers != int(b[0]) {
			return ErrComponent
		}
	}
	if visited != len(p.methods) {
		return ErrComponent
	}
	for b := p.constants; len(b) > 0; b = b[4:] {
		if b[1]&128 != 0 {
			continue
		}
		switch b[0] {
		case 5:
			if b[1] != 0 || int(binary.BigEndian.Uint16(b[2:])) >= p.image {
				return ErrComponent
			}
		case 6:
			// JCVM 3.1/3.2 §§6.8.3, 7.5.55–56. invokespecial
			// also uses a static reference for private instance
			// methods and constructors. The target must be concrete.
			loc := location{int(b[1]), int(binary.BigEndian.Uint16(b[2:]))}
			m, ok := p.methods[loc]
			if !ok || m.flags&0x8a == 0 || m.flags&0x40 != 0 {
				return ErrComponent
			}
		default:
			if _, ok := p.classes[int(binary.BigEndian.Uint16(b[1:]))]; !ok {
				return ErrComponent
			}
		}
	}
	return nil
}

// JCVM §6.15. Walk the variable-length debug records, including local
// variable and line tables. Their contents never enter the load file.
func (p *layout) debug(r *cursor) error {
	strings := r.u2()
	for range strings {
		if !utf8.Valid(r.take(r.u2())) || r.bad {
			return ErrComponent
		}
	}
	packages := 1
	if p.Extended() {
		packages = r.u1()
		if packages == 0 {
			return ErrComponent
		}
	}
	for range packages {
		if r.u2() >= strings {
			return ErrComponent
		}
		classes := r.u2()
		for range classes {
			if err := p.debugClass(r, strings); err != nil {
				return err
			}
		}
	}
	return nil
}

// JCVM §§6.15.2–6.15.2.1, tables 6-21 and 6-22.
func (p *layout) debugClass(r *cursor, strings int) error {
	name, flags, off := r.u2(), r.u2(), r.u2()
	super, source := r.u2(), r.u2()
	class, ok := p.classes[off]
	if !ok || flags&^0xe31 != 0 || class.isInterface != (flags&0x200 != 0) || name >= strings || super >= strings || source >= strings {
		return ErrComponent
	}
	interfaces, fields, methods := r.u1(), r.u2(), r.u2()
	for range interfaces {
		if r.u2() >= strings || r.bad {
			return ErrComponent
		}
	}
	for range fields {
		fieldName, descriptor, access := r.u2(), r.u2(), r.u2()
		if fieldName >= strings || descriptor >= strings || access&^0x1f != 0 || r.bad {
			return ErrComponent
		}
		r.take(4) // token, static field location or constant value
	}
	for range methods {
		if err := p.debugMethod(r, strings); err != nil {
			return err
		}
	}
	return nil
}

// JCVM §6.15.2.2. Local ranges are half-open. Line records use an
// inclusive end offset. Both refer to bytecodes after the method header.
func (p *layout) debugMethod(r *cursor, strings int) error {
	name, descriptor, flags := r.u2(), r.u2(), r.u2()
	if name >= strings || descriptor >= strings || flags&^0x41f != 0 {
		return ErrComponent
	}
	loc := p.location(r)
	header, body := r.u1(), r.u2()
	vars, lines := r.u2(), r.u2()
	if r.bad {
		return ErrComponent
	}
	m, ok := p.methods[loc]
	if flags&0x400 != 0 {
		if header+body+vars+lines != 0 || loc != (location{}) && (!ok || m.flags&0x40 == 0) {
			return ErrComponent
		}
		return nil
	}
	if !ok || m.flags&0x40 != 0 || header != 2 && header != 4 || m.end != loc.offset+header+body {
		return ErrComponent
	}
	extended := p.blocks[loc.block][loc.offset]&0x80 != 0
	if extended != (header == 4) {
		return ErrComponent
	}
	for range vars {
		r.u1()
		variable, kind, start, length := r.u2(), r.u2(), r.u2(), r.u2()
		if variable >= strings || kind >= strings || start+length > body || r.bad {
			return ErrComponent
		}
	}
	for range lines {
		start, end, line := r.u2(), r.u2(), r.u2()
		if start > end || end >= body || line == 0 || r.bad {
			return ErrComponent
		}
	}
	return nil
}

// JCVM §6.16. Resource sizes are unsigned u4 values restricted to 32767.
func (p *layout) staticResources(r *cursor) error {
	count := r.u2()
	if count == 0 || count > len(r.b)/6 {
		return ErrComponent
	}
	table := cursor{b: r.take(count * 6)}
	p.resources = make(map[uint16][]byte, count)
	for range count {
		id, n := uint16(table.u2()), table.u4()
		if _, ok := p.resources[id]; ok || n > 32767 {
			return ErrComponent
		}
		p.resources[id] = r.take(int(n))
	}
	return nil
}
