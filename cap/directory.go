package cap

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"errors"
	"io"
)

// archive/zip builds a File for every directory header before comparing
// the low 16 bits of the count. Bound both its preallocation and the
// actual headers first. Leave component and ZIP validation to the reader.
// PKWARE APPNOTE §§4.3.12, 4.3.14–16.
func checkDirectory(r io.ReaderAt, size int64) error {
	const endSize = 22
	if size < endSize {
		return zip.ErrFormat
	}
	// Match archive/zip's search window for the end record and comment.
	n := min(size, 65*1024)
	tail := make([]byte, n)
	if _, err := io.ReadFull(io.NewSectionReader(r, size-n, n), tail); err != nil {
		return err
	}
	i := bytes.LastIndex(tail[:len(tail)-endSize+4], []byte("PK\x05\x06"))
	if i < 0 {
		return zip.ErrFormat
	}
	end := size - n + int64(i)
	le := binary.LittleEndian
	count := uint64(le.Uint16(tail[i+10:]))
	length := uint64(le.Uint32(tail[i+12:]))
	offset := uint64(le.Uint32(tail[i+16:]))
	if count == 0xffff || length == 0xffffffff || offset == 0xffffffff {
		end64, count64, length64, offset64, err := readZIP64(r, end)
		if err != nil {
			return err
		}
		return validateDirectory(r, size, end64, count64, length64, offset64)
	}
	if err := validateDirectory(r, size, end, count, length, offset); err != nil {
		return err
	}
	// Go 1.26's archive/zip also consults a ZIP64 record when the 32-bit
	// directory size or offset equals 0xffff. Bound any valid ZIP64 directory
	// present without rejecting legal 65,535-byte non-ZIP64 archives.
	if length == 0xffff || offset == 0xffff {
		if end64, count64, length64, offset64, err := readZIP64(r, end); err == nil {
			return validateDirectory(r, size, end64, count64, length64, offset64)
		}
	}
	return nil
}

func readZIP64(r io.ReaderAt, end int64) (end64 int64, count, length, offset uint64, err error) {
	var locator [20]byte
	var record [56]byte
	if end < int64(len(locator)+len(record)) {
		return 0, 0, 0, 0, zip.ErrFormat
	}
	if err := readExactAt(r, locator[:], end-int64(len(locator))); err != nil {
		return 0, 0, 0, 0, err
	}
	le := binary.LittleEndian
	if string(locator[:4]) != "PK\x06\x07" || le.Uint32(locator[4:]) != 0 || le.Uint32(locator[16:]) != 1 {
		return 0, 0, 0, 0, zip.ErrFormat
	}
	at := le.Uint64(locator[8:])
	if at > uint64(end)-uint64(len(locator)+len(record)) {
		return 0, 0, 0, 0, zip.ErrFormat
	}
	end64 = int64(at)
	if err := readExactAt(r, record[:], end64); err != nil {
		return 0, 0, 0, 0, err
	}
	if string(record[:4]) != "PK\x06\x06" {
		return 0, 0, 0, 0, zip.ErrFormat
	}
	return end64, le.Uint64(record[32:]), le.Uint64(record[40:]), le.Uint64(record[48:]), nil
}

func validateDirectory(r io.ReaderAt, size, end int64, count, length, offset uint64) error {
	if count > MaxEntries {
		return ErrLimit
	}
	if length > uint64(end) {
		return zip.ErrFormat
	}
	// For prefixed archives archive/zip also tries the unadjusted offset.
	start := end - int64(length)
	if offset < uint64(start) {
		if err := countHeaders(r, int64(offset), size); err != nil {
			return err
		}
	}
	return countHeaders(r, start, size)
}

func countHeaders(r io.ReaderAt, pos, size int64) error {
	var h [46]byte
	for n := 0; pos <= size-int64(len(h)); n++ {
		if err := readExactAt(r, h[:], pos); err != nil {
			return err
		}
		if string(h[:4]) != "PK\x01\x02" {
			break
		}
		if n == MaxEntries {
			return ErrLimit
		}
		// Skip name, extra field and comment without allocating any of them.
		pos += int64(len(h))
		for _, field := range []int{28, 30, 32} {
			pos += int64(binary.LittleEndian.Uint16(h[field:]))
		}
	}
	return nil
}

func readExactAt(r io.ReaderAt, p []byte, off int64) error {
	n, err := r.ReadAt(p, off)
	if n == len(p) && (err == nil || errors.Is(err, io.EOF)) {
		return nil
	}
	if err != nil {
		return err
	}
	return io.ErrUnexpectedEOF
}
