package cmd

import (
	"bytes"
	"errors"
	"testing"

	"github.com/gomaja-labs/go-gp-card/internal/testutil"
	"github.com/gomaja-labs/go-gp-card/keyset"
	"github.com/gomaja-labs/go-gp-card/registry"
	"github.com/gomaja-labs/go-uicc/apdu"
	"github.com/gomaja-labs/go-uicc/bertlv"
)

func TestStoreBlocks(t *testing.T) {
	check := func(got []apdu.Command, expected []byte, limit int, format byte) {
		t.Helper()
		var b []byte
		for i, c := range got {
			p1 := format
			if i == len(got)-1 {
				p1 |= 0x80
			}
			if c.P1 != p1 || int(c.P2) != i || len(c.Data) > limit || len(c.Data) == 0 || c.Le != 0 {
				t.Fatal(i, c)
			}
			b = append(b, c.Data...)
		}
		if !bytes.Equal(b, expected) {
			t.Fatal("inconsistent reassembly")
		}
	}
	values := []DGI{{0x42, []byte{1, 2}}, {0x8113, testutil.Sequence(300)}}
	blocks, err := StoreDGIs(values, 9)
	if err != nil || len(blocks) < 2 || len(blocks[0].Data) != 5 || !bytes.Equal(blocks[1].Data[:5], testutil.Hex("8113ff012c")) {
		t.Fatal(blocks, err)
	}
	check(blocks, append(testutil.Hex("00420201028113ff012c"), values[1].Data...), 9, 8)
	tlvs := []bertlv.TLV{{Tag: 0x42, Value: []byte{3}}, {Tag: 0x5f20, Value: testutil.Sequence(128)}}
	blocks, err = StoreTLVs(tlvs, 6)
	if err != nil || len(blocks) < 2 || len(blocks[0].Data) != 3 {
		t.Fatal(err)
	}
	check(blocks, append(testutil.Hex("4201035f208180"), tlvs[1].Value...), 6, 0x10)
	for _, n := range []int{-1, 0, 1, 2, 4, 256} {
		if _, err := StoreDGIs(values, n); err == nil {
			t.Fatal(n)
		}
	}
	if _, err := StoreDGIs([]DGI{{1, make([]byte, 65535)}}, 255); !errors.Is(err, apdu.ErrLength) {
		t.Fatal(err)
	}
	if _, err := StoreDGIs([]DGI{{1, make([]byte, 65536)}}, 255); err == nil {
		t.Fatal("overlong")
	}
	if _, err := StoreTLVs([]bertlv.TLV{{Tag: 0xff}}, 255); err == nil {
		t.Fatal("bad tag")
	}
	if _, err := StoreData(StoreBlock{Data: []byte{1}, Format: 24}); err == nil {
		t.Fatal("bad mode")
	}
}
func TestConfirmation(t *testing.T) {
	if c, err := ParseConfirmation([]byte{0}); c != nil || err != nil {
		t.Fatal(c, err)
	}
	raw := testutil.Hex("0d02010202000301040105020607")
	got, err := ParseConfirmation(raw)
	clear(raw)
	if err != nil || got.Counter != 3 || !bytes.Equal(got.Receipt, []byte{1, 2}) || !bytes.Equal(got.UniqueData, []byte{4}) || len(got.TokenFields) != 2 || got.TokenFields[1][1] != 7 {
		t.Fatal(got, err)
	}
	for _, s := range []string{"", "02", "0100", "050001010100", "050002010000", "8100", "8000", "0600020100010000", "09000201000100000000"} {
		if _, err := ParseConfirmation(testutil.Hex(s)); err == nil {
			t.Fatal(s)
		}
	}
}

// Each header includes both BER lengths (outer confirmation and receipt).
// The counter and unique data keep their single-octet lengths.
func confirmationBytes(header string, receipt, unique int) []byte {
	b := append(testutil.Hex(header), testutil.Sequence(receipt)...)
	b = append(b, 2, 0x12, 0x34, byte(unique))
	return append(b, testutil.Sequence(unique)...)
}

func TestLongConfirmations(t *testing.T) {
	for _, tc := range []struct {
		header                string
		receipt, unique, wire int
	}{
		{"7f79", 121, 1, 128},
		{"81807a", 122, 1, 130},
		{"81ff81f8", 248, 1, 257},
		{"82010081f9", 249, 1, 259},
		{"82010e820100", 256, 7, 273},
		{"820186820100", 256, 127, 393},
		{"820187820100", 256, 128, 394},
		{"82fffd82fff5", 65525, 1, 65536},
	} {
		b := confirmationBytes(tc.header, tc.receipt, tc.unique)
		if len(b) != tc.wire {
			t.Fatalf("invalid fixture %s: %d", tc.header, len(b))
		}
		c, err := ParseConfirmation(b)
		clear(b)
		if err != nil || c == nil || c.Counter != 0x1234 || !bytes.Equal(c.Receipt, testutil.Sequence(tc.receipt)) ||
			!bytes.Equal(c.UniqueData, testutil.Sequence(tc.unique)) || len(c.TokenFields) != 0 {
			t.Errorf("wire length %d: %v", tc.wire, err)
		}
	}
	for _, b := range [][]byte{
		{0x81}, {0x82}, {0x82, 1}, {0x82, 0, 1, 0}, {0x80}, {0x83, 1, 0, 0},
		confirmationBytes("817f79", 121, 1),
		confirmationBytes("81808179", 121, 1),
		testutil.Hex("0700031234560178"), // three-byte confirmation counter
		testutil.Hex("0700810212340178"), // counter length must be one byte
		confirmationBytes("82fffe82fff6", 65526, 1),
		confirmationBytes("8200ff81f8", 248, 1),
		confirmationBytes("8201078200ff", 255, 1),
		confirmationBytes("82010e820100", 255, 7),
		confirmationBytes("82010e820100", 257, 7),
	} {
		if c, err := ParseConfirmation(b); c != nil || !errors.Is(err, ErrResponse) {
			t.Errorf("accepted malformed confirmation %x", b[:min(len(b), 6)])
		}
	}
}

func TestSelectProprietaryDuplicates(t *testing.T) {
	fci := func(extra string) []byte {
		p := testutil.Hex("9f6501ff" + extra)
		header := append([]byte{0x6f, byte(9 + len(p))}, testutil.Hex("8405a000000003a5")...)
		return append(append(header, byte(len(p))), p...)
	}
	got, err := ParseSelect(fci("df2001019f6e01ffdf200102"))
	if err != nil || len(got.Extra) != 2 || got.Extra[0].Tag != 0xdf20 || got.Extra[1].Tag != 0xdf20 ||
		!bytes.Equal(got.Extra[0].Value, []byte{1}) || !bytes.Equal(got.Extra[1].Value, []byte{2}) {
		t.Fatal("lost proprietary objects", got.Extra, err)
	}
	for _, extra := range []string{"9f6501ee", "73007300", "9f6e009f6e00"} {
		if _, err := ParseSelect(fci(extra)); !errors.Is(err, ErrResponse) {
			t.Errorf("accepted duplicate %s", extra)
		}
	}
}

func TestInventoryAndLongFields(t *testing.T) {
	r := keyRequest(t, keyset.AES, 16)
	r.Inventory = []keyset.KeyInfo{{ID: 1, Version: 2, Components: []keyset.Component{{Type: keyset.AES, Length: 16}}}}
	if _, err := PutKey(r); err == nil {
		t.Fatal("add over existing")
	}
	r.Replace = 2
	r.DEK.Version = 2
	if _, err := PutKey(r); err != nil {
		t.Fatal(err)
	}
	r.Inventory[0].Components[0].Length = 24
	if _, err := PutKey(r); err == nil {
		t.Fatal("replace with different length")
	}
	r = keyRequest(t, keyset.PSKTLS, 128)
	r.Keys.Version = 0x40
	c, err := PutKey(r)
	if err != nil || !bytes.HasPrefix(c.Data, testutil.Hex("408581828180")) {
		t.Fatal(c, err)
	}
	r.DEK.Mode = keyset.TLSKeySet
	r.DEK.PSKID = 2
	if _, err = PutKey(r); err != nil {
		t.Fatal(err)
	}
	r.CommandVersion = 0x40
	if _, err = PutKey(r); err == nil {
		t.Fatal("wrong TLS version")
	}
	c, err = InstallForLoad(LoadRequest{LoadFile: pkg, Hash: make([]byte, 32), Token: make([]byte, 128)})
	if err != nil || !bytes.HasSuffix(c.Data, append([]byte{0x81, 128}, make([]byte, 128)...)) {
		t.Fatal(err)
	}
}
func TestExtendedManagement(t *testing.T) {
	c, err := InstallForLoad(LoadRequest{Combined: true, LoadFile: pkg})
	if err != nil || c.P1 != 14 || c.P2 != 1 {
		t.Fatal(c, err)
	}
	c, err = InstallForInstallAndMakeSelectable(InstallRequest{Combined: true, Instance: app})
	if err != nil || c.P1 != 14 || c.P2 != 3 {
		t.Fatal(c, err)
	}
	n := uint32(1000)
	c, err = InstallForRegistryUpdate(RegistryRequest{Instance: app, Implicit: []byte{0x80}, Services: []byte{1, 2}, CumulativeNonVolatile: &n, Control: []bertlv.TLV{{Tag: 0x42, Value: []byte{1}}}})
	if err != nil || !bytes.Contains(c.Data, testutil.Hex("ef0d8304000003e8cf0180cb020102b603420101")) {
		t.Fatal(c, err)
	}
	if _, err := InstallForRegistryUpdate(RegistryRequest{Restrict: 1}); err != nil {
		t.Fatal(err)
	}
	if _, err := InstallForRegistryUpdate(RegistryRequest{Restrict: 0x80}); err == nil {
		t.Fatal("RFU restrict")
	}
	if _, err := InstallForMakeSelectable(SelectableRequest{Instance: app, Implicit: []byte{0xff}}); err == nil {
		t.Fatal("implicit")
	}
	wire(t, "80e4000003d0010000")(DeleteKeyID(0))
	wire(t, "80e40000074f05a00000000100")(DeletePackage(pkg, false))
	wire(t, "80e400400f4f05a000000004b6034201019e010200")(Delete(DeleteRequest{Mode: Hierarchy, Target: domain, Control: []bertlv.TLV{{Tag: 0x42, Value: []byte{1}}}, Token: []byte{2}}))
	if _, err := SetStatus(DomainHierarchy, registry.Personalized, domain); err == nil {
		t.Fatal("hierarchy state")
	}
}
func FuzzResponses(f *testing.F) {
	for _, s := range []string{resourceExample, "6f0d8405a000000003a5049f6501ff", "0d02010202000301040105020607", "0000", "00", "02ddada1", "e30b4f05a0000000039f700107"} {
		f.Add(testutil.Hex(s))
	}
	f.Add(testutil.Sequence(42))
	f.Add(confirmationBytes("81ff81f8", 248, 1))
	f.Add(confirmationBytes("82010e820100", 256, 7))
	f.Add(confirmationBytes("8200ff81f8", 248, 1))
	f.Add(testutil.Hex("6f158405a000000003a50c9f6501ffdf200101df200102"))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 65536 {
			return
		}
		if _, err := ParseResources(b); err == nil && (len(b) < 12 || len(b) > 33) {
			t.Fatal("unbounded FF21")
		}
		if c, err := ParseSelect(b); err == nil && (!c.AID.Valid() || c.MaxData < 1) {
			t.Fatal(c)
		}
		if p, err := ParsePutKeyResponse(b); err == nil && len(p.Checks)*3+1 != len(b) {
			t.Fatal(p)
		}
		if _, err := ParseCPLC(b); err == nil && len(b) != 42 && len(b) != 45 {
			t.Fatal(len(b))
		}
		if c, err := ParseConfirmation(b); err == nil && c != nil && len(c.UniqueData) == 0 {
			t.Fatal(c)
		}
		r := apdu.Response{Data: b, SW: 0x6310}
		for _, scope := range []Scope{Issuer, Applications, LoadFiles, Modules, DeletedFiles} {
			entries, more, err := (StatusQuery{Scope: scope}).Parse(r)
			if (err == nil) != more || more != (len(entries) > 0) {
				t.Fatal("invalid continuation")
			}
			for _, e := range entries {
				if !e.AID.Valid() || !e.HasState || e.HasPrivileges != (scope == Issuer || scope == Applications) {
					t.Fatal("unexpected response fields")
				}
				if scope == Issuer && !e.Privileges.Has(registry.SecurityDomain) {
					t.Fatal("issuer without security domain privilege")
				}
			}
		}
	})
}
func FuzzDGI(f *testing.F) {
	f.Add(testutil.Hex("811303010203420000"), byte(5))
	f.Add(append(testutil.Hex("0123ff0100"), testutil.Sequence(256)...), byte(128))
	f.Fuzz(func(t *testing.T, b []byte, limit byte) {
		ds, err := ParseDGIs(b)
		if err != nil {
			return
		}
		var data []byte
		for _, d := range ds {
			v, err := d.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			data = append(data, v...)
		}
		if !bytes.Equal(data, b) {
			t.Fatal("DGI round trip")
		}
		cs, err := StoreDGIs(ds, int(limit))
		if err != nil {
			return
		}
		var again []byte
		for i, c := range cs {
			if len(c.Data) > int(limit) || int(c.P2) != i || (c.P1&128 != 0) != (i == len(cs)-1) {
				t.Fatal(c)
			}
			again = append(again, c.Data...)
		}
		if !bytes.Equal(again, b) {
			t.Fatal("reassembly")
		}
	})
}
