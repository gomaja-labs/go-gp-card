package cmd

import (
	"bytes"
	"errors"
	"testing"

	"github.com/gomaja-labs/go-gp-card/internal/testutil"
	"github.com/gomaja-labs/go-uicc/aid"
	"github.com/gomaja-labs/go-uicc/apdu"
	"github.com/gomaja-labs/go-uicc/bertlv"
)

const resourceExample = "ff210e8101058203010000830400000080"

func TestExtendedResources(t *testing.T) {
	checkWire(t, GetDataResources(), "80caff2100")
	r, err := ParseResources(testutil.Hex(resourceExample))
	if err != nil || r.InstalledApplications != 5 || r.FreeNonVolatile != 65536 || r.FreeVolatile != 128 {
		t.Fatal(r, err)
	}
	r, err = ParseResources(testutil.Hex("ff21108101008208ffffffffffffffff830100"))
	if err != nil || r.FreeNonVolatile != ^uint64(0) {
		t.Fatal(r, err)
	}
	for _, b := range []string{"", "ff21", "ff2100", "ff2209810101820102830103", "ff21098101018201028301", "ff2109810101830102820103", "ff2109810101820102820103", "ff21088100820102830103", "ff210c810101820102830103840104", "ff2111810100820901ffffffffffffffff830100"} {
		if _, err := ParseResources(testutil.Hex(b)); !errors.Is(err, ErrResponse) {
			t.Fatal(b, err)
		}
	}
}

func TestUICCMenuRequired(t *testing.T) {
	q := StatusQuery{Scope: Applications}
	r := apdu.Response{SW: 0x9000, Data: testutil.Hex("e3144f05a0000000039f700107c503000000ea028000")}
	got, more, err := q.ParseUICC(r)
	if err != nil || more || len(got) != 1 || !got[0].HasMenu || len(got[0].Menu) != 0 {
		t.Fatal(got, more, err)
	}
	for _, b := range []string{"e3104f05a0000000039f700107c503000000", "e3124f05a0000000039f700107c503000000ea00"} {
		r.Data = testutil.Hex(b)
		if _, _, err = q.ParseUICC(r); err == nil {
			t.Fatal(b)
		}
		if _, _, err = q.Parse(r); err != nil {
			t.Fatal("base profile", err)
		}
	}
	q.Scope = LoadFiles
	r.Data = testutil.Hex("e30d4f05a0000000039f700101ea00")
	if _, _, err = q.ParseUICC(r); err != nil {
		t.Fatal(err)
	}
	r.Data = testutil.Hex("e30b4f05a0000000039f700101")
	if _, _, err = q.ParseUICC(r); err == nil {
		t.Fatal("missing EA")
	}
	q.Tags = []bertlv.Tag{0x4f}
	if _, _, err = q.ParseUICC(r); err != nil {
		t.Fatal(err)
	}
	r.SW = 0x91ff
	if _, _, err = q.ParseUICC(r); err == nil {
		t.Fatal("status outside GP successful response")
	}
}

func TestForbiddenLoadFiles(t *testing.T) {
	for _, test := range []struct {
		ids  []aid.AID
		want string
	}{{nil, "be074f05a000000004"}, {[]aid.AID{pkg, module}, "be154f05a0000000044f05a0000000014f05a000000002"}} {
		for _, limit := range []int{3, 5, 16, 255} {
			blocks, err := StoreForbiddenLoadFiles(domain, test.ids, limit)
			if err != nil {
				t.Fatal(err)
			}
			var data []byte
			for i, c := range blocks {
				p1 := byte(0x10)
				if i == len(blocks)-1 {
					p1 |= 0x80
				}
				if c.P1 != p1 || int(c.P2) != i || c.INS != 0xe2 || len(c.Data) > limit {
					t.Fatalf("%d: %+v", i, c)
				}
				data = append(data, c.Data...)
			}
			if !bytes.Equal(data, testutil.Hex(test.want)) {
				t.Fatal(data)
			}
		}
	}
	for _, bad := range [][]aid.AID{{"bad"}, {module, module}} {
		if _, err := StoreForbiddenLoadFiles(domain, bad, 30); err == nil {
			t.Fatal(bad)
		}
	}
	if _, err := StoreForbiddenLoadFiles("bad", nil, 30); err == nil {
		t.Fatal("bad SD")
	}
	var ids []aid.AID
	for i := range 36 {
		ids = append(ids, aid.AID([]byte{0xa1, 0, 0, 0, byte(i)}))
	}
	blocks, err := StoreForbiddenLoadFiles(domain, ids[:35], 32)
	if err != nil || len(blocks) != 8 || !bytes.HasPrefix(blocks[0].Data, []byte{0xbe, 0x81, 0xfc}) {
		t.Fatal(blocks, err)
	}
	if _, err = StoreForbiddenLoadFiles(domain, ids, 32); err == nil {
		t.Fatal("length exceeding two BER octets")
	}
}
