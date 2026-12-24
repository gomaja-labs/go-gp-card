package registry

import (
	"bytes"
	"testing"

	"github.com/gomaja-labs/go-gp-card/internal/testutil"
)

func BenchmarkGetStatus(b *testing.B) {
	data := bytes.Repeat(testutil.Hex(applicationEntry+fileEntry), 8)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := ParseGetStatus(data); err != nil {
			b.Fatal(err)
		}
	}
}
