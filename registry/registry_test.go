package registry

import (
	"bytes"
	"errors"
	"testing"

	"github.com/gomaja-labs/go-gp-card/internal/testutil"
	"github.com/gomaja-labs/go-uicc/bertlv"
)

func TestStateCodes(t *testing.T) {
	for kind, codes := range map[Kind][]State{
		ISD:         {OPReady, Initialized, Secured, CardLocked, Terminated},
		SSD:         {Installed, Selectable, Personalized, 0x83, 0x87, 0x8b, 0x8f},
		ELF:         {LogicallyDeleted, Loaded},
		Application: {Installed, Selectable, 0x17, 0x7f, 0x83, 0xff},
	} {
		for _, s := range codes {
			if !s.ValidFor(kind) {
				t.Errorf("%v state %02x", kind, s)
			}
		}
	}
	for k, v := range map[Kind]State{ISD: 3, SSD: 0x17, ELF: 7, Application: 4, 99: 1} {
		if v.ValidFor(k) {
			t.Fatal(k, v)
		}
	}
}
func TestPrivileges(t *testing.T) {
	masks := []Privileges{SecurityDomain, DAPVerification, DelegatedManagement, CardLock, CardTerminate, CardReset, CVMManagement, MandatedDAP, TrustedPath, AuthorizedManagement, TokenManagement, GlobalDelete, GlobalLock, GlobalRegistry, FinalApplication, GlobalService, ReceiptGeneration, CipheredLoadFileDataBlock, ContactlessActivation, ContactlessSelfActivation, SelfRemoval}
	for i, mask := range masks {
		want := Privileges(1) << (23 - i)
		if i == 1 || i == 2 {
			want |= SecurityDomain
		}
		if i == 7 {
			want |= DAPVerification
		}
		if mask != want || !mask.Has(want) {
			t.Fatalf("privilege %d: %06x", i, mask)
		}
		p := mask | SecurityDomain
		raw, err := p.MarshalBinary()
		if err != nil || len(raw) != 3 {
			t.Fatal(i, err)
		}
		got, err := ParsePrivileges(raw)
		if err != nil || got != p {
			t.Fatal(i, err, got)
		}
	}
	for _, p := range []Privileges{1 << 24, 7, 0x400000, 0x200000, 0x810000, AuthorizedManagement, SelfRemoval, DelegatedManagement | AuthorizedManagement, DelegatedManagement | TokenManagement, DelegatedManagement | ReceiptGeneration} {
		if _, err := p.MarshalBinary(); !errors.Is(err, ErrPrivileges) {
			t.Errorf("accepted %x", p)
		}
	}
	if _, err := ParsePrivileges([]byte{1, 2}); err == nil {
		t.Fatal("two octets")
	}
	if b, err := ParsePrivileges([]byte{0x80}); err != nil || b != SecurityDomain {
		t.Fatal(b, err)
	}
}

const applicationEntry = "e31d4f05a0000000019f700107c503808000cf0181cf0142ea058003010201"
const fileEntry = "e3244f05a0000000029f700101ce0201028405a0000000038405a000000004cc05a000000001"

func TestStatus(t *testing.T) {
	b := testutil.Hex(applicationEntry + fileEntry)
	got, err := ParseGetStatus(b)
	if err != nil || len(got) != 2 {
		t.Fatal(got, err)
	}
	clear(b)
	a, f := got[0], got[1]
	if a.AID.String() != "A000000001" || a.State != Selectable || a.Privileges != SecurityDomain|TrustedPath || !a.HasPrivileges || !bytes.Equal(a.ImplicitSelection, []byte{0x81, 0x42}) || len(a.Menu) != 1 || a.Menu[0] != (MenuEntry{1, 2, true}) {
		t.Fatalf("%+v", a)
	}
	if f.State != Loaded || f.HasPrivileges || !bytes.Equal(f.Version, []byte{1, 2}) || len(f.Modules) != 2 || f.Modules[1].String() != "A000000004" || f.SecurityDomain != a.AID {
		t.Fatalf("%+v", f)
	}
}
func TestStatusValidation(t *testing.T) {
	for _, s := range []string{"", "e300", "e3034f0101", "e3049f700107", "e3074f05a000000001", "e30e4f05a0000000014f05a000000001", "e302c500", "e303840101", "e302ce00", "e302cf00", "e303cf01ff", "e304ea02800000", "e305ea03800101", "e307ea058003000102", "e302c400", "e3029f70", "e303cc0100", "e100", "e3800000"} {
		if _, err := ParseGetStatus(testutil.Hex(s)); err == nil {
			t.Errorf("accepted %s", s)
		}
	}
	got, err := ParseSelected(testutil.Hex("e3079f700107c10108"))
	if err != nil || len(got) != 1 || !got[0].HasState || got[0].AID != "" || len(got[0].Extra) != 1 {
		t.Fatal(got, err)
	}
}
func FuzzGetStatus(f *testing.F) {
	for _, s := range []string{applicationEntry, fileEntry, applicationEntry + fileEntry, "e300", "e302cc00", "e307ea058003000102"} {
		f.Add(testutil.Hex(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		full, err := ParseGetStatus(b)
		selected, e := ParseSelected(b)
		if err == nil && (e != nil || len(full) != len(selected)) {
			t.Fatal("inconsistent status")
		}
		for _, r := range full {
			if !r.AID.Valid() || !r.HasState {
				t.Fatal(r)
			}
		}
		if e == nil {
			items, err := bertlv.Parse(b)
			if err != nil || len(items) != len(selected) {
				t.Fatal(err)
			}
		}
	})
}
