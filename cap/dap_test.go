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
		{crypto.SHA256, 16, "be101d38e9e2468acfe2407a54e1b515e3019393ee740cfc54749c5e2cdf0aa0", "9b63467c3bf15bbb57b338c8b795ef24"},
		{crypto.SHA384, 24, "e43c40b189ee1f65fb41e00200d3d593b1c1b4339ac75b2e4e14347f5183a51a3cf791811f470f1dd979c55d6909c30d", "46be89defc1e00a76004e7972ea11707"},
		{crypto.SHA512, 32, "4b8920d1d7bfd0f35f420c6429d7910918bda85a97b1b56eb047336418191ecc21fdccb34c349fced4b1d1fa3d78b3081275f709f3d428e31def22c6a3b275cc", "7a1ee48e799f2b296fa6f9863f76d3d4"},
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
