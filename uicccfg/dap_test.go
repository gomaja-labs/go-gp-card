package uicccfg

import (
	"bytes"
	"testing"

	"github.com/gomaja-labs/go-gp-card/internal/testutil"
	"github.com/gomaja-labs/go-gp-card/keyset"
	"github.com/gomaja-labs/go-uicc/aid"
)

func TestUICCSignatures(t *testing.T) {
	instance := aid.AID(testutil.Hex("a00000000101"))
	k, err := keyset.NewKey(2, keyset.AES, testutil.Sequence(16))
	if err != nil {
		t.Fatal(err)
	}
	defer k.Zero()
	tk := toolkit()
	a := Access{Domain: []byte{0xff}}
	b := Access{AID: aid.AID(testutil.Hex("a000000002")), Domain: []byte{2, 255, 255, 15}}
	for _, n := range []byte{4, 8} {
		key := DAPKey{Version: 0x11, Key: k, MACLength: n}
		mac, err := tk.DAP(instance, key)
		if err != nil || !bytes.Equal(mac, testutil.Hex("3cf487afd07f8120")[:n]) {
			t.Fatal(mac, err)
		}
		for _, tt := range []struct {
			a   Access
			tag string
		}{{a, "e88f39922d2bd3dd"}, {b, "824ccf7553df0fcc"}} {
			sig, err := tt.a.DomainDAP(instance, key)
			if err != nil || !bytes.Equal(sig, testutil.Hex(tt.tag)[:n]) {
				t.Fatal(sig, err)
			}
		}
		if _, err = tk.DAP("", key); err == nil {
			t.Fatal("missing instance")
		}
		if _, err = (Access{}).DomainDAP(instance, key); err == nil {
			t.Fatal("missing access domain")
		}
		if _, err = (Toolkit{}).DAP(instance, key); err == nil {
			t.Fatal("invalid toolkit")
		}
	}
	for _, key := range []DAPKey{{Version: 1, Key: k, MACLength: 4}, {Version: 0x11, Key: k, MACLength: 16}, {Version: 0x11, MACLength: 8}} {
		if _, err = tk.DAP(instance, key); err == nil {
			t.Fatal("invalid key")
		}
	}
}
