package cap

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/gomaja-labs/go-gp-card/internal/testutil"
)

// JCVM 3.2 §§6.6, 6.10.4 and 6.13. An applet's public static install
// consumes three words. Only public shareable interfaces are exported.
func TestAppletLinks(t *testing.T) {
	for name, change := range map[string]func(fixture){
		"implementation class exported": func(m fixture) { m.component(Export, testutil.Hex("0100020000")) },
		"private install":               func(m fixture) { m["Descriptor.cap"][14] = 0x0a },
		"non-shareable interface":       func(m fixture) { m["Class.cap"][15] = 0x80 },
		"non-public interface":          func(m fixture) { m["Descriptor.cap"][26] = 0xc0 },
		"wrong nargs":                   func(m fixture) { m["Method.cap"][5] = 0x20 },
		"extended header nargs":         func(m fixture) { m.component(Method, testutil.Hex("00800102007a")) },
		"duplicate export":              func(m fixture) { m.component(Export, append([]byte{2}, bytes.Repeat(m["Export.cap"][4:], 2)...)) },
	} {
		t.Run(name, func(t *testing.T) {
			m := components(2, false)
			change(m)
			if _, err := Parse(m.zip()); !errors.Is(err, ErrComponent) {
				t.Fatalf("invalid link: %v", err)
			}
		})
	}
}

// A CAP is a single JAR (PKWARE APPNOTE 6.3.10 §§4.4.13, 4.4.19–24).
func TestSingleDiskDirectory(t *testing.T) {
	for _, off := range []int{4, 6, 8} {
		raw := components(2, false).zip()
		end := raw[len(raw)-22:]
		binary.LittleEndian.PutUint16(end[off:], 1)
		if _, err := Parse(raw); !errors.Is(err, zip.ErrFormat) {
			t.Errorf("end field %d: %v", off, err)
		}
	}
	raw := components(2, false).zip()
	end := raw[len(raw)-22:]
	start := binary.LittleEndian.Uint32(end[16:])
	raw[start+34] = 1
	if _, err := Parse(raw); !errors.Is(err, zip.ErrFormat) {
		t.Errorf("file on a second disk: %v", err)
	}
	raw[start+34] = 0
	binary.LittleEndian.PutUint32(end[16:], start+1)
	if _, err := Parse(raw); !errors.Is(err, zip.ErrFormat) {
		t.Errorf("directory overlaps end record: %v", err)
	}
}

// Preserve ZIP checksums, directory sizes and a complete resource table
// so every input reaches C4 assembly and short LOAD segmentation.
func FuzzArchiveBlocks(f *testing.F) {
	for _, ext := range []bool{false, true} {
		for _, n := range []int{0, 1, 63, 128, 255, 256, 1024} {
			f.Add(ext, byte(17), make([]byte, n))
		}
	}
	f.Fuzz(func(t *testing.T, ext bool, limit byte, payload []byte) {
		if len(payload) > 32767 {
			return
		}
		m := components(3, ext)
		info := binary.BigEndian.AppendUint32([]byte{0, 1, 0, 18}, uint32(len(payload)))
		m.component(StaticResources, append(info, payload...))
		raw := m.zip()
		file, err := ParseDirectory(bytes.NewReader(raw), int64(len(raw)), "foo/javacard")
		clear(raw)
		if err != nil || !bytes.Equal(file.Resource(18), payload) {
			t.Fatal("archive round trip", err)
		}
		want := file.LFDB()
		blocks, err := file.Blocks(int(limit))
		if len(want) > 256*int(limit) {
			if !errors.Is(err, ErrLoad) || len(blocks) != 0 {
				t.Fatal("block limit", err)
			}
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		for i, b := range blocks {
			n := min(int(limit), len(want))
			if int(b.Number) != i || b.Last != (n == len(want)) || cap(b.Data) != n || !bytes.Equal(b.Data, want[:n]) {
				t.Fatal("block framing", i)
			}
			clear(b.Data)
			want = want[n:]
		}
		if len(want) != 0 || !bytes.Equal(file.Resource(18), payload) {
			t.Fatal("incomplete or aliased image")
		}
	})
}

func TestBlockLengthBoundaries(t *testing.T) {
	for _, n := range []int{1, 127, 128, 255, 256, 256*255 - 4, 256*255 - 3} {
		f := &File{components: map[Tag][]byte{Header: bytes.Repeat([]byte{0x5a}, n)}}
		want := f.LFDB()
		got, err := f.Blocks(255)
		if len(want) > 256*255 {
			if !errors.Is(err, ErrLoad) || got != nil {
				t.Fatal(n, err)
			}
			continue
		}
		if err != nil {
			t.Fatal(n, err)
		}
		for i, b := range got {
			width := min(255, len(want))
			if int(b.Number) != i || b.Last != (width == len(want)) || cap(b.Data) != width || !bytes.Equal(b.Data, want[:width]) {
				t.Fatal("C4 boundary", n, i)
			}
			clear(b.Data)
			want = want[width:]
		}
		if len(want) != 0 || !bytes.Equal(f.components[Header], bytes.Repeat([]byte{0x5a}, n)) {
			t.Fatal("incomplete or shared", n)
		}
	}
}

// Export offsets name declarations, and each array index is the token
// used by importers (JCVM 3.2 §§4.3.7.2–4, 6.13 and 6.14.2–4).
func TestExportTokens(t *testing.T) {
	for name, change := range map[string]func(fixture){
		"valid":           func(fixture) {},
		"class token":     func(m fixture) { m["Descriptor.cap"][4] = 1 },
		"field token":     func(m fixture) { m["Descriptor.cap"][13] = 1 },
		"private field":   func(m fixture) { m["Descriptor.cap"][14] = 0x0a },
		"middle of field": func(m fixture) { m["Export.cap"][9] = 1 },
		"method token":    func(m fixture) { m["Descriptor.cap"][20] = 1 },
	} {
		t.Run(name, func(t *testing.T) {
			h := testutil.Hex
			m := libraryFixture()
			copy(m["Directory.cap"][27:], h("0002"))
			m.component(StaticField, h("00020000000000020000"))
			d := m["Descriptor.cap"][3:]
			d[7] = 1
			m.component(Descriptor, bytes.Join([][]byte{d[:10], h("00090000008004"), d[10:]}, nil))
			m.component(Export, h("010002010100000001"))
			change(m)
			_, err := Parse(m.zip())
			if name == "valid" && err != nil || name != "valid" && !errors.Is(err, ErrComponent) {
				t.Fatalf("export: %v", err)
			}
		})
	}
}

func TestInterfaceDescriptorCounts(t *testing.T) {
	m := components(2, false)
	d := m["Descriptor.cap"][3:]
	d[26] = 1
	m.component(Descriptor, bytes.Join([][]byte{d[:31], {0x80, 3}, d[31:]}, nil))
	if _, err := Parse(m.zip()); !errors.Is(err, ErrComponent) {
		t.Errorf("interface implemented list: %v", err)
	}
}
