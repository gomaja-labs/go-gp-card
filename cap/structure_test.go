package cap

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/gomaja-labs/go-gp-card/internal/testutil"
)

// component replaces an info field and maintains both sizes. All other
// directory fields remain under the control of the individual test.
func (m fixture) component(tag Tag, info []byte) {
	pos := 3
	for i := Header; i <= tag; i++ {
		name := i.String() + ".cap"
		width := 2
		if _, ok := m[name+"x"]; ok {
			width = 4
			name += "x"
		}
		if i != tag {
			pos += width
			continue
		}
		raw := []byte{byte(i)}
		if width == 4 {
			raw = binary.BigEndian.AppendUint32(raw, uint32(len(info)))
		} else {
			raw = binary.BigEndian.AppendUint16(raw, uint16(len(info)))
		}
		copy(m["Directory.cap"][pos:], raw[1:])
		if tag == Directory && len(info) >= pos-3 {
			copy(info[pos-3:], raw[1:])
		}
		m[name] = append(raw, info...)
	}
}

func privatePackage() fixture {
	m := components(3, true)
	h := testutil.Hex
	// One public package from Header and one private package, each with a
	// separate class and method block. Only the public package is exported.
	m.component(Class, append(m["Class.cap"][3:], h("00000200ff000000000000")...))
	m.component(Method, h("02000000090000000d0001307a0001307a"))
	m.component(RefLocation, h("020000000000000000"))
	m.component(Descriptor, h("02"+
		"020001000200000000010009000001000400010000000000c1000d0000000000"+
		"01ff00000e0000000001ff080100010004000100000000"+
		"0001ffff04b431"))
	d := m["Directory.cap"]
	d[len(d)-2] = 2
	delete(m, "Debug.capx")
	binary.BigEndian.PutUint32(d[31:35], 0)
	return m
}

func TestPrivatePackageAndMethodBlocks(t *testing.T) {
	m := privatePackage()
	file, err := Parse(m.zip())
	if err != nil {
		t.Fatal(err)
	}
	if len(file.Packages) != 1 || len(file.Applets) != 1 || file.Applets[0].Block != 0 || !file.Extended() {
		t.Fatal(file)
	}
	for _, change := range []func(fixture){
		func(m fixture) { m["Method.capx"][5] = 1 },
		func(m fixture) { m["Method.capx"][9] = 8 },
		func(m fixture) { m["Method.capx"][13] = 9 },
		func(m fixture) { m["Method.capx"][13] = 17 },
		func(m fixture) { m["RefLocation.capx"][5] = 1 },
		func(m fixture) { m["Descriptor.capx"][50] = 2 },
		func(m fixture) { m["Applet.cap"][11] = 2 },
	} {
		c := privatePackage()
		change(c)
		if _, err := Parse(c.zip()); !errors.Is(err, ErrComponent) {
			t.Fatal("invalid block reference", err)
		}
	}
}

func TestComponentCrossReferences(t *testing.T) {
	h := testutil.Hex
	for name, change := range map[string]func(fixture){
		"invalid install signature":     func(m fixture) { b := m["Descriptor.cap"]; b[len(b)-1] = 0x21 },
		"out of range signature offset": func(m fixture) { m["Descriptor.cap"][18] = 3 },
		"unreferenced method bytes":     func(m fixture) { m.component(Method, h("0001307a00")) },
		"reserved method flag":          func(m fixture) { m["Descriptor.cap"][14] = 0x29 },
		"reserved class flag":           func(m fixture) { m["Descriptor.cap"][5] = 3 },
		"bad handler index":             func(m fixture) { m["Descriptor.cap"][24] = 1 },
		"pool class offset":             func(m fixture) { m.component(ConstantPool, h("000101000400")) },
		"pool static field":             func(m fixture) { m.component(ConstantPool, h("000105000100")) },
		"pool signature":                func(m fixture) { m["Descriptor.cap"][37] = 0xfe },
		"export method":                 func(m fixture) { m.component(Export, h("01000200010002")) },
		"export field":                  func(m fixture) { m.component(Export, h("01000201000000")) },
		"debug empty string pool":       func(m fixture) { m.component(Debug, h("000000000000")) },
		"debug bad class index":         func(m fixture) { m.component(Debug, h("000100014100000001000100010002000000000000000000")) },
		"bad signature nibble":          func(m fixture) { m.component(Descriptor, append(m["Descriptor.cap"][3:], 1, 0x90)) },
		"truncated reference type":      func(m fixture) { m.component(Descriptor, append(m["Descriptor.cap"][3:], 1, 0x60)) },
		"null exception extent": func(m fixture) {
			m.component(Method, h("01000b0000000b000001307a"))
			m["Descriptor.cap"][16] = 9
			m["Applet.cap"][12] = 9
		},
	} {
		t.Run(name, func(t *testing.T) {
			m := components(2, false)
			change(m)
			if _, err := Parse(m.zip()); !errors.Is(err, ErrComponent) {
				t.Fatalf("invalid component accepted %v", err)
			}
		})
	}
}

// Keep the implementation class and its static method, without the
// applet declaration and its accompanying shareable interface.
func libraryFixture() fixture {
	m := components(2, false)
	delete(m, "Applet.cap")
	m["Header.cap"][9] &^= 4
	clear(m["Directory.cap"][7:9])
	m["Directory.cap"][34] = 0
	m.component(Class, m["Class.cap"][3:15])
	m.component(Export, testutil.Hex("01000200010001"))
	d := m["Descriptor.cap"][3:]
	d[0] = 1
	m.component(Descriptor, append(d[:22:22], d[31:]...))
	return m
}

// JCVM 3.1/3.2 §§6.8.3, 7.5.55–56. The second method starts at
// offset 4, after the install method. Its type at offset 7 is ()void.
func TestStaticMethodrefTargets(t *testing.T) {
	for _, tc := range []struct {
		name          string
		flags, offset byte
		export, valid bool
	}{
		{"private instance", 0x02, 4, false, true},
		{"static", 0x09, 4, false, true},
		{"constructor", 0x81, 4, false, true},
		{"public virtual", 0x01, 4, false, false},
		{"protected virtual", 0x04, 4, false, false},
		{"abstract private", 0x42, 4, false, false},
		{"abstract static", 0x48, 4, false, false},
		{"abstract constructor", 0xc0, 4, false, false},
		{"unknown method", 0x02, 5, false, false},
		{"export private instance", 0x02, 4, true, false},
		{"export public static", 0x09, 4, true, true},
		{"export protected constructor", 0x84, 4, true, true},
		{"export private static", 0x0a, 4, true, false},
		{"export package constructor", 0x80, 4, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := libraryFixture()
			m.component(ConstantPool, []byte{0, 1, 6, 0, 0, tc.offset})
			code := testutil.Hex("0001307a")
			second := []byte{1, tc.flags, 0, 4, 0, 7, 0, 1, 0, 0, 0, 0}
			if tc.flags&0x40 != 0 {
				code = append(code, 0x40, 0)
				second[7] = 0
			} else {
				code = append(code, 0, 0x10, 0x7a)
			}
			m.component(Method, code)
			d := m["Descriptor.cap"][3 : 3+22 : 3+22]
			d[9] = 2
			d = append(d, second...)
			m.component(Descriptor, append(d, testutil.Hex("0001000704b4310110")...))
			if tc.export {
				m.component(Export, testutil.Hex("010002000200010004"))
			}
			_, err := Parse(m.zip())
			if tc.valid && err != nil || !tc.valid && !errors.Is(err, ErrComponent) {
				t.Fatalf("flags %02x, valid=%t, err=%v", tc.flags, tc.valid, err)
			}
		})
	}
}

func TestArchiveSelection(t *testing.T) {
	m := components(2, false)
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	for _, prefix := range []string{"a/javacard/", "b/javacard/"} {
		for name, data := range m {
			w, err := z.Create(prefix + name)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = w.Write(data); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(buf.Bytes()); !errors.Is(err, ErrComponent) {
		t.Fatal("ambiguous directory")
	}
	for _, folder := range []string{"a/javacard", "b/javacard"} {
		f, err := ParseDirectory(bytes.NewReader(buf.Bytes()), int64(buf.Len()), folder)
		if err != nil || !bytes.Equal(f.LoadFileDataBlock(), testutil.Hex(canonical)) {
			t.Fatal(folder, err)
		}
	}
	raw := m.zip()
	at := bytes.Index(raw, m["Header.cap"])
	if at < 0 {
		t.Fatal("missing header")
	}
	raw[at+4] ^= 1
	if _, err := Parse(raw); !errors.Is(err, zip.ErrChecksum) {
		t.Fatal(err)
	}
}

func TestCustomComponent(t *testing.T) {
	m := components(2, false)
	d := m["Directory.cap"][3:]
	d[len(d)-1] = 1
	d = append(d, testutil.Hex("80000205f000000001")...)
	m.component(Directory, d)
	m["Private.cap"] = testutil.Hex("800002aabb")
	f, err := Parse(m.zip())
	if err != nil || f.Custom[128].String() != "F000000001" || !bytes.Equal(f.Component(128), m["Private.cap"]) || bytes.Contains(f.LoadFileDataBlock(), m["Private.cap"]) {
		t.Fatal(err)
	}
	for _, b := range []byte{0, 127, 129, 255} {
		m["Private.cap"][0] = b
		if _, err = Parse(m.zip()); err == nil {
			t.Fatal("unlisted component", b)
		}
	}
}

// JCVM 3.2 §§6.10.1–3 and 6.14. A handler references only instructions
// in its owning method. Its offsets are relative to the method block.
func withHandlers(count byte) fixture {
	m := components(2, false)
	start := 1 + 8*count
	code := start + 4
	b := []byte{count}
	for i := range count {
		// Adjacent handlers for the same range. Only the last one sets stop.
		var stop byte
		if i+1 == count {
			stop = 0x80
		}
		b = append(b, 0, code, stop, 1, 0, code+1+i, 0, 0)
	}
	m.component(Method, append(b, 0x80, 1, 3, 0, 0, 0, 0x7a))
	m["Descriptor.cap"][16] = start
	m["Descriptor.cap"][20] = 3
	m["Descriptor.cap"][22] = count
	m["Applet.cap"][12] = start
	return m
}

func TestExceptionTable(t *testing.T) {
	for _, count := range []byte{1, 2} {
		if _, err := Parse(withHandlers(count).zip()); err != nil {
			t.Fatal(count, err)
		}
	}
	t.Run("nested", func(t *testing.T) {
		m := withHandlers(2)
		m["Method.cap"][3+12] = 2
		if _, err := Parse(m.zip()); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("adjacent", func(t *testing.T) {
		m := withHandlers(2)
		m["Method.cap"][3+10]++
		m["Method.cap"][3+3] = 0x80
		if _, err := Parse(m.zip()); err != nil {
			t.Fatal(err)
		}
	})
	for name, change := range map[string]func(method, descriptor []byte){
		"missing handler":   func(_, d []byte) { d[19] = 1 },
		"index past end":    func(_, d []byte) { d[21] = 1 },
		"unsorted":          func(b, _ []byte) { b[6], b[14] = b[14], b[6] },
		"premature stop":    func(b, _ []byte) { b[3] = 0x80 },
		"missing stop":      func(b, _ []byte) { b[11] = 0 },
		"start in header":   func(b, _ []byte) { b[2]-- },
		"handler in header": func(b, _ []byte) { b[6] -= 2 },
		"handler past end":  func(b, _ []byte) { b[14]++ },
		"empty range":       func(b, _ []byte) { b[4] = 0 },
		"range past end":    func(b, _ []byte) { b[4] = 4 },
		"catch past pool":   func(b, _ []byte) { b[8] = 1 },
		"extended reserved": func(b, _ []byte) { b[17] |= 1 },
		"abstract header":   func(b, _ []byte) { b[17] |= 0x40 },
		"truncated body":    func(_, d []byte) { d[17]++ },
	} {
		t.Run(name, func(t *testing.T) {
			m := withHandlers(2)
			change(m["Method.cap"][3:], m["Descriptor.cap"][3:])
			if _, err := Parse(m.zip()); !errors.Is(err, ErrComponent) {
				t.Fatal("bad exception table accepted", err)
			}
		})
	}
}

func TestInterfaceMethod(t *testing.T) {
	m := components(2, false)
	d := m["Descriptor.cap"][3:]
	info := append([]byte(nil), d[:22]...)
	// Interface declarations have signatures but do not occupy method blocks.
	info = append(info, testutil.Hex("00c1000c0000000001004100000004000000000000")...)
	m.component(Descriptor, append(info, d[31:]...))
	if _, err := Parse(m.zip()); err != nil {
		t.Fatal(err)
	}
	for _, i := range []int{1, 12, 16, 18} {
		b := m["Descriptor.cap"][3+22:]
		b[i] ^= 0x40
		if _, err := Parse(m.zip()); !errors.Is(err, ErrComponent) {
			t.Fatal(i, err)
		}
		b[i] ^= 0x40
	}
}
