package cap

import (
	"bytes"
	"crypto"
	"errors"
	"testing"

	"github.com/gomaja-labs/go-gp-card/internal/testutil"
	"github.com/gomaja-labs/go-gp-card/keyset"
	"github.com/gomaja-labs/go-uicc/aid"
	"github.com/gomaja-labs/go-uicc/bertlv"
)

func TestLoadFileDAP(t *testing.T) {
	file, err := Parse(components(2, false).zip())
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		kind              crypto.Hash
		size              int
		digest, signature string
	}{
		{crypto.SHA256, 16, "4898b60c1ec7a2cc38c5663063a3b8d25dd5011217719270720f7046965d08d7", "280d4dca492c4e4a61c9dd765f125759"},
		{crypto.SHA384, 24, "004d0647b768b4a129de47419be42c7da812bc640cd2e8e2d277e41e16793d29731804a9de184c411f74ea368682b39e", "3bc3c14bea569064e7e245bd2386afea"},
		{crypto.SHA512, 32, "9f48d2931236ccd7a2ea4854c9ad58ec326fc521746ef40982e01a919abb7e1204db00adc9399ba93d3d4f2dde76ff972ff85f69ce48d62c9162edbffaae1309", "261690a209b7c57ed0beb8cfe62465e2"},
	} {
		key, err := keyset.NewKey(1, keyset.AES, testutil.Sequence(tt.size))
		if err != nil {
			t.Fatal(err)
		}
		digest, err := file.Digest(tt.kind, LoadOptions{})
		if err != nil || !bytes.Equal(digest, testutil.Hex(tt.digest)) {
			t.Fatal(digest, err)
		}
		dap, err := NewAESDAP(aid.ISDR, key, digest)
		if err != nil || !bytes.Equal(dap.Signature, testutil.Hex(tt.signature)) {
			t.Fatal(dap, err)
		}
		opts := LoadOptions{DAPs: []DAP{dap}}
		wire, err := file.BuildLoadFile(opts)
		if err != nil {
			t.Fatal(err)
		}
		fields, err := bertlv.Parse(wire)
		if err != nil || len(fields) != 2 || fields[0].Tag != 0xe2 || fields[1].Tag != 0xc4 || !bytes.Equal(fields[0].Children[1].Value, dap.Signature) {
			t.Fatal(err)
		}
		same, err := file.Digest(tt.kind, opts)
		if err != nil || !bytes.Equal(same, digest) || !dap.VerifyAES(key, same) {
			t.Fatal("DAP entered its own hash")
		}
		opts.IncludeDescriptor = true
		different, err := file.Digest(tt.kind, opts)
		if err != nil || dap.VerifyAES(key, different) {
			t.Fatal("descriptor change missed")
		}
		for _, n := range []int{20, 31, 32, 48, 64} {
			_, err = NewAESDAP(aid.ISDR, key, make([]byte, n))
			if expected := n == 32 && tt.size == 16 || n == 48 && tt.size <= 24 || n == 64; expected != (err == nil) {
				t.Fatalf("AES%d digest length %d: %v", tt.size*8, n, err)
			}
		}
		key.Zero()
		if dap.VerifyAES(key, digest) {
			t.Fatal("zeroed key")
		}
	}
	if _, err := file.Digest(crypto.SHA1, LoadOptions{}); !errors.Is(err, ErrLoad) {
		t.Fatal("unexpected hash")
	}
	if _, err := NewAESDAP("", keyset.Key{}, nil); !errors.Is(err, ErrLoad) {
		t.Fatal(err)
	}
}
