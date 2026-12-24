package cap

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/gomaja-labs/go-gp-card/internal/testutil"
	"github.com/gomaja-labs/go-uicc/aid"
	"github.com/gomaja-labs/go-uicc/bertlv"
)

type fixture map[string][]byte

func components(minor byte, extended bool) fixture {
	h := testutil.Hex
	body := map[int][]byte{
		1: h("decaffed020206010205a00000000100"), 3: h("0106a000000001010001"), 4: h("01000107a0000000620101"),
		5: h("000101800300"), 6: h("000000800300ff0000000000"), 7: h("0001307a"), 8: make([]byte, 10), 9: h("00000000"), 10: h("0100020000"),
		11: h("010001000200000000010009000100040001000000000001ffff04b431"), 12: h("000100014100000000"),
	}
	ext := map[int]bool{13: true}
	body[1][4] = minor
	count := 12
	size := 33
	if minor == 1 {
		count, size = 11, 31
		body[1] = body[1][:15]
		body[6] = body[6][2:]
		body[10][2] = 0
		body[11][4] = 0
		delete(body, 12)
	}
	if minor == 3 {
		count, size = 13, 37
		body[6] = append(body[6], 0)
		body[13] = h("0001001200000003010203")
	}
	if extended {
		size = 46
		for _, i := range []int{7, 9, 11, 12} {
			ext[i] = true
		}
		body[1] = h("decaffed03020e010205a00000000101000106a000000001020141")
		body[3] = h("0106a00000000101000001")
		body[7] = append(h("0100000005"), body[7]...)
		body[9] = append([]byte{1}, body[9]...)
		body[10] = append([]byte{1}, body[10]...)
		body[11] = h("0101000100020000000001000900000100040001000000000001ffff04b431")
		body[12] = h("00010001410100000000")
	}
	// Applet packages export only public shareable interfaces (JCVM §6.13).
	off := byte(len(body[6]))
	body[6] = append(body[6], 0xc0)
	body[10][len(body[10])-3] = off
	index := 0
	if extended {
		index = 1
	}
	body[11][index] = 2
	tail := len(body[11]) - 7
	iface := []byte{0, 0xc1, 0, off, 0, 0, 0, 0, 0}
	body[11] = bytes.Join([][]byte{body[11][:tail], iface, body[11][tail:]}, nil)
	body[2] = make([]byte, size)
	var d []byte
	for i := 1; i <= count; i++ {
		if ext[i] {
			d = binary.BigEndian.AppendUint32(d, uint32(len(body[i])))
		} else {
			d = binary.BigEndian.AppendUint16(d, uint16(len(body[i])))
		}
	}
	d = append(d, 0, 0, 0, 0, 0, 0, 1, 1)
	if extended {
		d = append(d, 1)
	}
	body[2] = append(d, 0)
	names := []string{"", "Header", "Directory", "Applet", "Import", "ConstantPool", "Class", "Method", "StaticField", "RefLocation", "Export", "Descriptor", "Debug", "StaticResources"}
	files := fixture{}
	for i, v := range body {
		name := names[i] + ".cap"
		b := []byte{byte(i)}
		if ext[i] {
			name += "x"
			b = binary.BigEndian.AppendUint32(b, uint32(len(v)))
		} else {
			b = binary.BigEndian.AppendUint16(b, uint16(len(v)))
		}
		files[name] = append(b, v...)
	}
	return files
}
func (m fixture) zip() []byte {
	var out bytes.Buffer
	w := zip.NewWriter(&out)
	for _, name := range slices.Sorted(maps.Keys(m)) {
		f, err := w.CreateHeader(&zip.FileHeader{Name: "foo/javacard/" + name, Method: zip.Store})
		if err != nil {
			panic(err)
		}
		if _, err = f.Write(m[name]); err != nil {
			panic(err)
		}
	}
	if err := w.Close(); err != nil {
		panic(err)
	}
	return out.Bytes()
}

const canonical = "010010decaffed020206010205a0000000010002002100100021000a000b0006000d0004000a000400050026000900000000000001010004000b01000107a000000062010103000a0106a00000000101000106000d000000800300ff0000000000c00700040001307a08000a000000000000000000000a000501000c000005000600010180030009000400000000"

func TestCAP(t *testing.T) {
	for _, c := range []struct {
		minor    byte
		extended bool
	}{{1, false}, {2, false}, {3, false}, {3, true}} {
		files := components(c.minor, c.extended)
		files["metadata.txt"] = []byte("ignored")
		b := files.zip()
		f, err := Parse(b)
		if err != nil {
			t.Fatalf("2.%d extended=%v: %v", c.minor, c.extended, err)
		}
		clear(b)
		if f.Format != (Version{2, c.minor}) || f.Extended() != c.extended || f.AID.String() != "A000000001" || f.Version != (Version{2, 1}) || len(f.Packages) != 1 || len(f.Applets) != 1 || f.Applets[0].AID.String() != "A00000000101" || f.Applets[0].Offset != 1 || len(f.Imports) != 1 || f.Imports[0].AID.String() != "A0000000620101" {
			t.Fatalf("%+v", f)
		}
		if f.Sizes[ConstantPool] != 6 || f.Sizes[StaticField] != 10 {
			t.Fatal(f.Sizes)
		}
		if c.minor == 3 && (!bytes.Equal(f.Resource(0x12), []byte{1, 2, 3}) || f.Resource(0x13) != nil) {
			t.Fatal("resource")
		}
		if c.minor == 2 {
			expected := testutil.Hex(canonical)
			if raw := f.LoadFileDataBlock(); !bytes.Equal(raw, expected) {
				t.Fatalf("LFDB %x", raw)
			}
			hash := f.LFDBHash()
			if fmt.Sprintf("%x", hash) != "4898b60c1ec7a2cc38c5663063a3b8d25dd5011217719270720f7046965d08d7" {
				t.Fatalf("hash %x", hash)
			}
			if !bytes.Equal(f.LFDB(), append([]byte{0xc4, 0x81, 142}, expected...)) {
				t.Fatal("C4 encoding")
			}
			clear(f.Component(Header))
			if sha256.Sum256(f.LoadFileDataBlock()) != hash {
				t.Fatal("alias")
			}
		}
		load, err := f.BuildLoadFile(LoadOptions{IncludeDescriptor: true, DAPs: []DAP{{Domain: aid.ISDR, Signature: []byte{1, 2, 3}}}})
		fields, e := bertlv.Parse(load)
		if err != nil || e != nil || len(fields) != 2 || fields[0].Tag != 0xe2 || len(fields[0].Children) != 2 || fields[1].Tag != 0xc4 || !bytes.Equal(fields[1].Value, append(f.LoadFileDataBlock(), f.Component(Descriptor)...)) {
			t.Fatal(err, e)
		}
		blocks, err := f.Blocks(17)
		if err != nil {
			t.Fatal(err)
		}
		var whole []byte
		for i, block := range blocks {
			if len(block.Data) > 17 || int(block.Number) != i || block.Last != (i == len(blocks)-1) {
				t.Fatal(block)
			}
			whole = append(whole, block.Data...)
		}
		if !bytes.Equal(whole, f.LFDB()) {
			t.Fatal("reassembly")
		}
	}
}

func TestSplitLimits(t *testing.T) {
	for _, n := range []int{-1, 0, 1, 255, 256, 257} {
		blocks, err := Split(make([]byte, 256), n)
		if (err == nil) != (n == 1 || n == 255) {
			t.Fatal(n, err)
		}
		if n == 1 && (len(blocks) != 256 || !blocks[255].Last || blocks[255].Number != 255) {
			t.Fatal("last block")
		}
	}
	if _, err := Split(make([]byte, 257), 1); err == nil {
		t.Fatal("rollover")
	}
	if _, err := Split(nil, 1); err == nil {
		t.Fatal("empty")
	}
}
func TestMalformed(t *testing.T) {
	for i, change := range []func(fixture){
		func(m fixture) { delete(m, "Directory.cap") }, func(m fixture) { delete(m, "Header.cap") },
		func(m fixture) { m["Header.cap"][3] ^= 1 }, func(m fixture) { m["Header.cap"][7] = 4 },
		func(m fixture) { m["Header.cap"][9] = 0x86 }, func(m fixture) { m["Applet.cap"][5] ^= 1 },
		func(m fixture) { m["Directory.cap"][4]++ }, func(m fixture) { m["Import.cap"][3] = 2 },
		func(m fixture) { m["Method.cap"][3] = 10 }, func(m fixture) { m["Class.cap"][5] = 0x10 },
		func(m fixture) { m["ConstantPool.cap"][5] = 7 }, func(m fixture) { m["StaticField.cap"][4] = 1 },
		func(m fixture) { m["Descriptor.cap"][3] = 3 }, func(m fixture) { m["Export.cap"][3] = 2 },
		func(m fixture) { m["Debug.cap"][3] = 1 }, func(m fixture) { m["RefLocation.cap"][4] = 255 },
		func(m fixture) { m["header.CAP"] = m["Header.cap"] }, func(m fixture) { m["other/Header.cap"] = m["Header.cap"] },
		func(m fixture) { m["../Header.cap"] = m["Header.cap"] }, func(m fixture) { m["Unknown.cap"] = []byte{127, 0, 1, 0} },
		func(m fixture) { m["Import.cap"] = m["Class.cap"] }, func(m fixture) { m["Applet.cap"] = m["Applet.cap"][:5] },
	} {
		m := components(2, false)
		change(m)
		if _, err := Parse(m.zip()); !errors.Is(err, ErrCAP) {
			t.Errorf("mutation %d: %v", i, err)
		}
	}
	for _, b := range [][]byte{nil, {}, []byte("PK"), fixture{}.zip()} {
		if _, err := Parse(b); err == nil {
			t.Fatal("bad zip")
		}
	}
	if _, err := ParseReader(strings.NewReader(""), 1<<32); err == nil {
		t.Fatal("oversize")
	}
}
func FuzzCAP(f *testing.F) {
	f.Add(components(2, false).zip())
	f.Add(components(3, true).zip())
	f.Add(fixture{}.zip())
	f.Add(fixture{"Header.cap": components(2, false)["Header.cap"]}.zip())
	f.Add([]byte("PK"))
	f.Fuzz(func(t *testing.T, b []byte) {
		file, err := Parse(b)
		if err != nil {
			return
		}
		v, err := bertlv.ParseOne(file.LFDB())
		if err != nil || v.Tag != 0xc4 || sha256.Sum256(v.Value) != file.LFDBHash() || !file.AID.Valid() {
			t.Fatal(err)
		}
	})
}
func FuzzComponent(f *testing.F) {
	for _, ext := range []bool{false, true} {
		m := components(3, ext)
		b, _ := debugInfo(ext)
		m.component(Debug, b)
		if ext {
			f.Add(m["Debug.capx"])
		} else {
			f.Add(m["Debug.cap"])
		}
	}
	for _, m := range []fixture{components(2, false), components(3, true)} {
		for _, name := range slices.Sorted(maps.Keys(m)) {
			f.Add(m[name])
		}
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) == 0 || len(b) > 65535 || b[0] == 0 || Tag(b[0]) > StaticResources {
			return
		}
		tag := Tag(b[0])
		for _, extended := range []bool{false, true} {
			m := components(3, extended)
			// Repair the size fields to reach checks inside the component.
			header := 3
			if _, ok := m[tag.String()+".capx"]; ok {
				header = 5
			}
			if len(b) < header {
				continue
			}
			m.component(tag, bytes.Clone(b[header:]))
			if file, err := Parse(m.zip()); err == nil && len(file.LFDB()) < 3 {
				t.Fatal("empty LFDB")
			}
		}
	})
}

func TestArchiveLimits(t *testing.T) {
	const limit = 4 << 20
	if _, err := ParseReader(bytes.NewReader(nil), limit+1); !errors.Is(err, ErrLimit) {
		t.Errorf("oversized archive: %v", err)
	}
	files := components(2, false)
	for len(files) < MaxEntries {
		files[fmt.Sprintf("extra/%d.txt", len(files))] = nil
	}
	raw := files.zip()
	if _, err := Parse(append(make([]byte, limit-len(raw)), raw...)); err != nil {
		t.Fatal("at limit", err)
	}
	files["extra/overflow.txt"] = nil
	if _, err := Parse(files.zip()); !errors.Is(err, ErrLimit) {
		t.Fatal("too many entries", err)
	}
}

// A small count in the end record must not let archive/zip allocate
// thousands of entries before the host detects the overflow.
func TestArchiveDirectoryCount(t *testing.T) {
	raw := components(2, false).zip()
	end := raw[len(raw)-22:]
	offset := binary.LittleEndian.Uint32(end[16:])
	dir := raw[offset : len(raw)-22]
	first := dir[:46+int(binary.LittleEndian.Uint16(dir[28:]))]
	extra := bytes.Repeat(first, MaxEntries)
	binary.LittleEndian.PutUint32(end[12:], uint32(len(dir)+len(extra)))
	bad := bytes.Join([][]byte{raw[:offset], extra, dir, end}, nil)
	if _, err := Parse(bad); !errors.Is(err, ErrLimit) {
		t.Fatalf("misleading directory count: %v", err)
	}
}

func TestArchiveZip64Directory(t *testing.T) {
	raw := components(2, false).zip()
	end := raw[len(raw)-22:]
	le := binary.LittleEndian
	record := make([]byte, 56)
	copy(record, "PK\x06\x06")
	le.PutUint64(record[4:], 44)
	le.PutUint16(record[12:], 45)
	le.PutUint16(record[14:], 45)
	le.PutUint64(record[24:], uint64(le.Uint16(end[8:])))
	le.PutUint64(record[32:], uint64(le.Uint16(end[10:])))
	le.PutUint64(record[40:], uint64(le.Uint32(end[12:])))
	le.PutUint64(record[48:], uint64(le.Uint32(end[16:])))
	locator := make([]byte, 20)
	copy(locator, "PK\x06\x07")
	le.PutUint64(locator[8:], uint64(len(raw)-22))
	le.PutUint32(locator[16:], 1)
	copy(end[8:20], bytes.Repeat([]byte{0xff}, 12))
	archive := func() []byte {
		return bytes.Join([][]byte{raw[:len(raw)-22], record, locator, end}, nil)
	}
	if _, err := Parse(archive()); err != nil {
		t.Fatal(err)
	}
	for _, field := range []int{4, 16, 20, 24, 48} {
		record[field]++
		if _, err := Parse(archive()); !errors.Is(err, zip.ErrFormat) {
			t.Errorf("inconsistent ZIP64 field %d: %v", field, err)
		}
		record[field]--
	}
	le.PutUint64(record[32:], 1<<16+le.Uint64(record[32:]))
	if _, err := Parse(archive()); !errors.Is(err, ErrLimit) {
		t.Fatal("wrapped ZIP64 count", err)
	}
	le.PutUint64(locator[8:], ^uint64(0))
	if _, err := Parse(archive()); !errors.Is(err, zip.ErrFormat) {
		t.Fatal("out-of-range locator", err)
	}
}

// A ReaderAt may signal EOF together with a full final read.
type eofReader struct{ *bytes.Reader }

func (r eofReader) ReadAt(p []byte, off int64) (int, error) {
	n, err := r.Reader.ReadAt(p, off)
	if off+int64(n) == r.Size() {
		return n, io.EOF
	}
	return n, err
}

func TestDirectoryFullReadAtEOF(t *testing.T) {
	raw := components(2, false).zip()
	r := eofReader{bytes.NewReader(raw)}
	if _, err := ParseReader(r, r.Size()); err != nil {
		t.Fatal(err)
	}
	// A 24-byte comment makes the end record plus comment 46 bytes, so the
	// trailing header probe ends exactly at EOF with a full 46-byte read.
	withComment := append(append([]byte(nil), raw...), bytes.Repeat([]byte{'c'}, 24)...)
	binary.LittleEndian.PutUint16(withComment[len(raw)-2:], 24)
	rc := eofReader{bytes.NewReader(withComment)}
	if _, err := ParseReader(rc, rc.Size()); err != nil {
		t.Fatalf("with 24-byte comment: %v", err)
	}
}

func TestCheckDirectoryZip64LegacySizeSentinel(t *testing.T) {
	le := binary.LittleEndian
	// 1500 * 46 = 69,000 > 0xffff so the 32-bit length=0xffff passes bounds,
	// offset=0 hits the leading zero byte, and end-0xffff lands mid-header,
	// ensuring only the Go 1.26 ZIP64 check catches the excessive entry count.
	const fakeCount = 1500
	hdr := make([]byte, 46)
	copy(hdr, "PK\x01\x02")
	dir := bytes.Repeat(hdr, fakeCount)
	const dirOff = 1
	recOff := uint64(dirOff + len(dir))
	record := make([]byte, 56)
	copy(record, "PK\x06\x06")
	le.PutUint64(record[4:], 44)
	le.PutUint64(record[24:], fakeCount)
	le.PutUint64(record[32:], fakeCount)
	le.PutUint64(record[40:], uint64(len(dir)))
	le.PutUint64(record[48:], dirOff)
	locator := make([]byte, 20)
	copy(locator, "PK\x06\x07")
	le.PutUint64(locator[8:], recOff)
	le.PutUint32(locator[16:], 1)
	end := make([]byte, 22)
	copy(end, "PK\x05\x06")
	le.PutUint16(end[8:], 1)
	le.PutUint16(end[10:], 1)
	le.PutUint32(end[12:], 0xffff)
	le.PutUint32(end[16:], 0)
	buf := bytes.Join([][]byte{{0}, dir, record, locator, end}, nil)
	if err := checkDirectory(bytes.NewReader(buf), int64(len(buf))); !errors.Is(err, ErrLimit) {
		t.Fatalf("size=0xffff with ZIP64 record: got %v, want ErrLimit", err)
	}

	// Without a ZIP64 record, a legal 65,535-byte 32-bit directory is accepted.
	plain := make([]byte, 0xffff+22)
	copy(plain[0xffff:], "PK\x05\x06")
	le.PutUint16(plain[0xffff+8:], 1)
	le.PutUint16(plain[0xffff+10:], 1)
	le.PutUint32(plain[0xffff+12:], 0xffff)
	le.PutUint32(plain[0xffff+16:], 0)
	if err := checkDirectory(bytes.NewReader(plain), int64(len(plain))); err != nil {
		t.Fatalf("plain 0xffff directory without ZIP64: %v", err)
	}
}

func TestCheckDirectoryUnadjustedOffsetChecked(t *testing.T) {
	le := binary.LittleEndian
	hdr := make([]byte, 46)
	copy(hdr, "PK\x01\x02")
	fakeDir := bytes.Repeat(hdr, MaxEntries+1)
	tailDir := make([]byte, 64)
	end := make([]byte, 22)
	copy(end, "PK\x05\x06")
	le.PutUint16(end[8:], 1)
	le.PutUint16(end[10:], 1)
	le.PutUint32(end[12:], uint32(len(tailDir)))
	le.PutUint32(end[16:], 0)
	buf := bytes.Join([][]byte{fakeDir, tailDir, end}, nil)
	if err := checkDirectory(bytes.NewReader(buf), int64(len(buf))); !errors.Is(err, ErrLimit) {
		t.Fatalf("unadjusted offset with excessive headers: got %v, want ErrLimit", err)
	}
}
