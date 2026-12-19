package cap

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/gomaja-labs/go-gp-card/internal/testutil"
)

// A class with a field, interface, method, variable and line record.
// Return the named field offsets for targeted malformed fixtures.
func debugInfo(extended bool) ([]byte, map[string]int) {
	var b []byte
	pos := map[string]int{}
	put := func(n uint16) { b = binary.BigEndian.AppendUint16(b, n) }
	at := func(name string, n uint16) { pos[name] = len(b); put(n) }
	names := []string{"test", "Demo", "java/lang/Object", "Demo.java", "value", "B", "install", "([BSB)V", "args", "[B", "Marker"}
	put(uint16(len(names)))
	for _, name := range names {
		put(uint16(len(name)))
		b = append(b, name...)
	}
	if extended {
		b = append(b, 1)
	}
	at("package", 0)
	put(1)
	at("class", 1)
	at("class flags", 1)
	at("location", 2)
	at("super", 2)
	at("source", 3)
	b = append(b, 1)
	put(1)
	put(1)
	at("interface", 10)
	at("field", 4)
	at("field descriptor", 5)
	at("field flags", 2)
	put(0)
	put(0)
	at("method", 6)
	at("method descriptor", 7)
	at("method flags", 9)
	if extended {
		b = append(b, 0)
	}
	at("method offset", 1)
	b = append(b, 2)
	at("method size", 1)
	put(1)
	put(1)
	b = append(b, 0)
	at("variable", 8)
	at("variable descriptor", 9)
	at("start", 0)
	at("extent", 1)
	at("line start", 0)
	at("line end", 0)
	put(7)
	return b, pos
}

func TestDebugReferences(t *testing.T) {
	for _, ext := range []bool{false, true} {
		b, pos := debugInfo(ext)
		m := components(3, ext)
		m.component(Debug, b)
		file, err := Parse(m.zip())
		if err != nil {
			t.Fatal(ext, err)
		}
		other := bytes.Clone(b)
		other[len(other)-1] = 9
		m.component(Debug, other)
		modified, err := Parse(m.zip())
		if err != nil || modified.LFDBHash() != file.LFDBHash() {
			t.Fatal("debug lines entered load image", err)
		}
		for name, off := range pos {
			broken := bytes.Clone(b)
			binary.BigEndian.PutUint16(broken[off:], 0xffff)
			m.component(Debug, broken)
			if _, err := Parse(m.zip()); !errors.Is(err, ErrComponent) {
				t.Errorf("extended %v accepted invalid %s", ext, name)
			}
		}
	}
}

// Compact debug lengths saturate at FFFF while the file name switches
// extension. The header does not acquire a four-byte length (JCVM §6.2).
func TestLargeCompactDebug(t *testing.T) {
	for _, n := range []int{65534, 65535, 65536} {
		b := binary.BigEndian.AppendUint16([]byte{0, 1}, uint16(n-8))
		b = append(b, bytes.Repeat([]byte{'a'}, n-8)...)
		b = append(b, 0, 0, 0, 0)
		m := components(2, false)
		m.component(Debug, b)
		if n >= 65535 {
			binary.BigEndian.PutUint16(m["Debug.cap"][1:], 65535)
			binary.BigEndian.PutUint16(m["Directory.cap"][25:], 65535)
			m["Debug.capx"] = m["Debug.cap"]
			delete(m, "Debug.cap")
		}
		file, err := Parse(m.zip())
		if err != nil || file.Sizes[Debug] != uint32(n) {
			t.Fatal(n, err)
		}
	}
}

func TestStaticImage(t *testing.T) {
	m := components(2, false)
	// Two array references, two bytes of zeros and three literal bytes.
	copy(m["Directory.cap"][27:], testutil.Hex("000900020003"))
	body := testutil.Hex("00090002000203000107040002000100020003010203")
	m.component(StaticField, body)
	if _, err := Parse(m.zip()); err != nil {
		t.Fatal(err)
	}
	for _, idx := range []int{1, 3, 5, 6, 8, 10, 12, 16, 18} {
		broken := bytes.Clone(body)
		broken[idx] = 0xff
		m.component(StaticField, broken)
		if _, err := Parse(m.zip()); !errors.Is(err, ErrComponent) {
			t.Errorf("offset %d: %v", idx, err)
		}
	}
}
