package cap

import "testing"

func BenchmarkBlocks(b *testing.B) {
	f, err := Parse(components(2, false).zip())
	if err != nil {
		b.Fatal(err)
	}
	// Exercise assembly and chunking separately from ZIP parsing.
	f.components[Method] = append([]byte{byte(Method), 0x40, 0}, make([]byte, 16384)...)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := f.Blocks(223); err != nil {
			b.Fatal(err)
		}
	}
}
