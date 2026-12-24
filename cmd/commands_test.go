package cmd

import (
	"bytes"
	"errors"
	"testing"

	"github.com/gomaja-labs/go-gp-card/internal/testutil"
	"github.com/gomaja-labs/go-gp-card/registry"
	"github.com/gomaja-labs/go-gp-card/uicccfg"
	"github.com/gomaja-labs/go-uicc/aid"
	"github.com/gomaja-labs/go-uicc/apdu"
	"github.com/gomaja-labs/go-uicc/bertlv"
)

const (
	pkg    aid.AID = "\xa0\x00\x00\x00\x01"
	module aid.AID = "\xa0\x00\x00\x00\x02"
	app    aid.AID = "\xa0\x00\x00\x00\x03"
	domain aid.AID = "\xa0\x00\x00\x00\x04"
)

func wire(t *testing.T, expected string) func(apdu.Command, error) {
	t.Helper()
	return func(c apdu.Command, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		checkWire(t, c, expected)
	}
}
func TestManagementCommands(t *testing.T) {
	checkWire(t, SelectISD(), "00a4040000")
	wire(t, "00a4040008a00000015100000000")(Select("\xa0\x00\x00\x01\x51\x00\x00\x00", false))
	wire(t, "00a4040205a00000000300")(Select(app, true))
	checkWire(t, GetDataKeyInfo(), "80ca00e000")
	checkWire(t, GetDataCPLC(), "80ca9f7f00")
	wire(t, "80ca00e106d00103d2013200")(GetDataIndividualKey(3, 0x32))
	wire(t, "80f28002024f0000")(GetStatus(StatusQuery{Scope: Issuer}))
	wire(t, "80f240030d4f05a0000000035c044f9f70c500")(GetStatus(StatusQuery{Scope: Applications, Search: app.Bytes(), Next: true, Tags: []bertlv.Tag{0x4f, 0x9f70, 0xc5}}))
	wire(t, "80e40000074f05a00000000300")(DeleteObject(app))
	wire(t, "80e40080074f05a00000000100")(DeletePackage(pkg, true))
	wire(t, "80e4000006d00102d2010100")(DeleteKey(2, 1))
	wire(t, "80e4000003d2010100")(DeleteKeySet(1))
	wire(t, "80f0807f")(SetStatus(Issuer, registry.CardLocked, ""))
	wire(t, "80f0408005a000000003")(SetStatus(Applications, registry.Locked, app))
	wire(t, "80f0600005a000000004")(SetStatus(DomainHierarchy, 0, domain))
	wire(t, "80e800010301020300")(Load(1, false, []byte{1, 2, 3}))
	wire(t, "80e8800201ff00")(Load(2, true, []byte{255}))
}
func TestInstallForms(t *testing.T) {
	wire(t, "80e602000a05a0000000010000000000")(InstallForLoad(LoadRequest{LoadFile: pkg}))
	r := InstallRequest{LoadFile: pkg, Module: module, Instance: app}
	wire(t, "80e60c001a05a00000000105a00000000205a0000000030300000002c9000000")(InstallForInstallAndMakeSelectable(r))
	wire(t, "80e604001a05a00000000105a00000000205a0000000030300000002c9000000")(InstallForInstall(r))
	wire(t, "80e608000e000005a00000000303040000000000")(InstallForMakeSelectable(SelectableRequest{Instance: app, CardReset: true}))
	wire(t, "80e610001005a0000000040005a00000000300000000")(InstallForExtradition(ExtraditionRequest{Domain: domain, Target: app}))
	pr := registry.GlobalService
	wire(t, "80e640000e000005a00000000303000100000000")(InstallForRegistryUpdate(RegistryRequest{Instance: app, Privileges: &pr}))
	wire(t, "80e620000b000005a00000000300000000")(InstallForPersonalization(app))
}
func TestInvalidCommands(t *testing.T) {
	bad := func(c apdu.Command, err error) {
		t.Helper()
		if err == nil || len(c.Data) != 0 {
			t.Errorf("%+v %v", c, err)
		}
	}
	bad(Select("123", false))
	bad(GetStatus(StatusQuery{}))
	bad(GetStatus(StatusQuery{Scope: Open}))
	bad(GetStatus(StatusQuery{Scope: Modules, Search: make([]byte, 17)}))
	bad(GetStatus(StatusQuery{Scope: Issuer, Tags: []bertlv.Tag{0x1f}}))
	bad(GetDataIndividualKey(0x80, 1))
	bad(Load(0, true, nil))
	bad(Load(255, false, []byte{1}))
	bad(Load(1, false, make([]byte, 256)))
	bad(DeleteKeySet(0))
	bad(DeleteKey(0x80, 1))
	bad(DeleteObject(""))
	bad(SetStatus(LoadFiles, registry.Loaded, pkg))
	bad(SetStatus(Issuer, registry.Installed, ""))
	bad(SetStatus(Applications, registry.Locked, ""))
	bad(InstallForLoad(LoadRequest{LoadFile: pkg, Token: []byte{1}}))
	bad(InstallForLoad(LoadRequest{LoadFile: pkg, Hash: []byte{1}}))
	bad(InstallForInstall(InstallRequest{Instance: app, LoadFile: pkg, Privileges: registry.CardReset}))
	bad(InstallForInstallAndMakeSelectable(InstallRequest{Instance: app, LoadFile: pkg, Parameters: uicccfg.Parameters{Application: make([]byte, 250)}}))
	bad(InstallForExtradition(ExtraditionRequest{Domain: domain}))
	bad(InstallForRegistryUpdate(RegistryRequest{}))
}

func TestResponses(t *testing.T) {
	fci, err := ParseSelect(testutil.Hex("6f0d8405a000000003a5049f6501ff"))
	if err != nil || fci.AID != app || fci.MaxData != 255 {
		t.Fatal(fci, err)
	}
	b := testutil.Sequence(42)
	for _, raw := range [][]byte{b, append([]byte{0x9f, 0x7f, 42}, b...)} {
		c, err := ParseCPLC(raw)
		if err != nil || c.ICFabricator != 1 || c.ICSerial != 0x0c0d0e0f || c.PersonalizerEquipment != 0x26272829 {
			t.Fatal(c, err)
		}
	}
	data := testutil.Hex("e30b4f05a0000000039f700107")
	items, more, err := ParseStatus(apdu.Response{Data: data, SW: 0x6310})
	if err != nil || !more || len(items) != 1 || items[0].AID != app {
		t.Fatal(items, more, err)
	}
	var status *apdu.StatusError
	if _, _, err = ParseStatus(apdu.Response{SW: 0x6a88}); !errors.As(err, &status) {
		t.Fatal(err)
	}
	if _, err = ParseCPLC(b[:41]); err == nil {
		t.Fatal("short CPLC")
	}
	if _, err = ParseSelect(data); err == nil {
		t.Fatal("non-FCI")
	}
}

func TestDGI(t *testing.T) {
	for _, n := range []int{0, 1, 127, 254, 255, 256, 65535} {
		d := DGI{ID: 0x8113, Data: testutil.Sequence(n)}
		b, err := d.MarshalBinary()
		if err != nil || len(b) != n+3 && n < 255 || n >= 255 && (b[2] != 255 || len(b) != n+5) {
			t.Fatal(n, err)
		}
		got, err := ParseDGIs(b)
		if err != nil || len(got) != 1 || got[0].ID != d.ID || !bytes.Equal(got[0].Data, d.Data) {
			t.Fatal(n, err)
		}
	}
	for _, s := range []string{"", "0123", "123401", "1234ff", "1234ff000100", "1234ff0100"} {
		if _, err := ParseDGIs(testutil.Hex(s)); err == nil {
			t.Fatal(s)
		}
	}
	wire(t, "80e2880005811302abcd")(StoreData(StoreBlock{Format: FormatDGI, Last: true, Data: testutil.Hex("811302abcd")}))
	wire(t, "80e291010342010a00")(StoreData(StoreBlock{Format: FormatTLV, Last: true, Number: 1, Response: true, Data: testutil.Hex("42010a")}))
}

func TestQueryContext(t *testing.T) {
	checkWire(t, GetData(0x2f00), "00cb2f00025c0000")
	for _, tc := range []struct {
		scope Scope
		raw   string
		want  bool
	}{
		{Issuer, "e3104f05a0000000039f70010fc503800000", true},
		{Issuer, "e3104f05a0000000039f70010fc503000000", false},
		{Issuer, "e3104f05a0000000039f700107c503040000", false},
		{Issuer | Applications, "e3104f05a0000000039f700107c503040000", true},
		{Issuer, "e3104f05a0000000039f700103c503800000", false},
		{Applications, "e3104f05a0000000039f700103c503000000", true},
		{Applications, "e30b4f05a0000000039f700107", false},
		{Applications, "e3104f05a0000000039f700117c503800000", false},
		{Applications, "e3104f05a0000000039f700117c503000000", true},
		{LoadFiles, "e30b4f05a0000000039f700101", true},
		{LoadFiles, "e3094f05a000000003cc00", false},
		{LoadFiles, "e30b4f05a0000000039f700100", false},
		{DeletedFiles, "e30b4f05a0000000039f700100", true},
		{DeletedFiles, "e30b4f05a0000000039f700101", false},
		{Modules, "e3124f05a0000000039f7001018405a000000002", true},
		{LoadFiles, "e3124f05a0000000039f7001018405a000000002", false},
		{Applications | LoadFiles, "e30b4f05a0000000039f700101", true},
		{Applications | LoadFiles, "e30b4f05a0000000039f700103", false},
	} {
		q := StatusQuery{Scope: tc.scope}
		r := apdu.Response{SW: 0x6310, Data: testutil.Hex(tc.raw)}
		entries, more, err := q.Parse(r)
		if (err == nil) != tc.want || more != tc.want || (len(entries) == 1) != tc.want {
			t.Errorf("%02x %s: %v %v %v", tc.scope, tc.raw, entries, more, err)
		}
	}
	q := StatusQuery{Scope: Applications, Tags: []bertlv.Tag{0x4f}}
	got, more, err := q.Parse(apdu.Response{SW: 0x9000, Data: testutil.Hex("e3074f05a000000003")})
	if err != nil || more || len(got) != 1 || got[0].AID != app {
		t.Fatal(got, more, err)
	}
	if _, more, err = q.Parse(apdu.Response{SW: 0x6310, Data: []byte{1}}); err == nil || more {
		t.Fatal(more, err)
	}
	if _, _, err = q.Parse(apdu.Response{SW: 0x6a88}); err == nil {
		t.Fatal("failed status")
	}
}

func TestFCIDetails(t *testing.T) {
	// Proprietary data with card recognition, life cycle, maximum Lc,
	// an issuer-specific child, and a second extension in the FCI.
	raw := testutil.Hex("6f208405a000000003a514730306012a9f6e0201029f650201008103010203420101")
	info, err := ParseSelect(raw)
	clear(raw)
	if err != nil || info.AID != app || info.MaxData != 256 || !bytes.Equal(info.LifeCycle, []byte{1, 2}) || len(info.Extra) != 2 || len(info.Recognition) != 1 || info.Recognition[0].Tag != 6 {
		t.Fatal(info, err)
	}
	for _, bad := range []string{
		"6f0e8405a0000000038405a000000003",
		"6f098405a000000003a500",
		"6f09840100a5049f6501ff",
		"6f0d8405a000000003a5049f650100",
		"6f0f8405a000000003a5069f6503000001",
		"6f118405a000000003a5089f6501019f650102",
		"6f138405a000000003a5049f6501ffa5049f650102",
	} {
		if _, err := ParseSelect(testutil.Hex(bad)); !errors.Is(err, ErrResponse) {
			t.Fatal(bad, err)
		}
	}
}

func TestInstallParameterContext(t *testing.T) {
	r := InstallRequest{LoadFile: pkg, Module: module, Instance: app, Privileges: registry.SecurityDomain}
	r.Parameters.Application = testutil.Hex("420101")
	if _, err := InstallForInstall(r); err != nil {
		t.Fatal(err)
	}
	r.Parameters.Application = testutil.Hex("420201")
	if _, err := InstallForInstallAndMakeSelectable(r); err == nil {
		t.Fatal("truncated SD parameters")
	}
	r.Parameters.Application = nil
	r.Parameters.System = &uicccfg.System{Extra: []bertlv.TLV{{Tag: 0xcf, Value: []byte{0x80}}}}
	if _, err := InstallForInstall(r); err == nil {
		t.Fatal("implicit selection before making selectable")
	}
	if _, err := InstallForInstallAndMakeSelectable(r); err != nil {
		t.Fatal(err)
	}
	r.Parameters.System.Code = new(uint32)
	if _, err := InstallForInstallAndMakeSelectable(r); err == nil {
		t.Fatal("load quota during install")
	}
	r.Parameters = uicccfg.Parameters{}
	r.Privileges = 1
	if _, err := InstallForInstallAndMakeSelectable(r); err == nil {
		t.Fatal("reserved privilege")
	}
	r.Privileges = 0
	r.Instance = "bad"
	if _, err := InstallForInstallAndMakeSelectable(r); !errors.Is(err, aid.ErrLength) {
		t.Fatal(err)
	}
	if _, err := InstallForPersonalization(""); err == nil {
		t.Fatal("empty personalization target")
	}
	if _, err := DeleteKeyID(0x80); err == nil {
		t.Fatal("invalid key identifier")
	}
}

func FuzzInstall(f *testing.F) {
	for _, n := range []int{0, 1, 125, 126, 127, 128, 220, 224, 225, 226, 227, 228, 254, 255, 256, 512} {
		f.Add(testutil.Sequence(n), []byte{}, false)
		f.Add(testutil.Sequence(n), testutil.Sequence(128), true)
	}
	f.Fuzz(func(t *testing.T, appData, token []byte, chaining bool) {
		if len(appData) > 65535 || len(token) > 65535 {
			return
		}
		berSize := func(n int) int {
			switch {
			case n < 128:
				return n + 1
			case n < 256:
				return n + 2
			default:
				return n + 3
			}
		}
		expected := 3*6 + 4 + berSize(1+berSize(len(appData))) + berSize(len(token))
		c, err := InstallForInstallAndMakeSelectable(InstallRequest{LoadFile: pkg, Module: module, Instance: app, AllowChaining: chaining, Token: token, Parameters: uicccfg.Parameters{Application: appData}})
		if expected > 65535 || !chaining && expected > 255 {
			if err == nil || len(c.Data) != 0 {
				t.Fatal("oversized command accepted")
			}
			return
		}
		if err != nil || len(c.Data) != expected || c.Extended || c.P1 != 12 || c.Le != 256 {
			t.Fatal(expected, len(c.Data), err)
		}
		param, err := uicccfg.Parameters{Application: appData}.MarshalBinary()
		if err != nil || !bytes.Contains(c.Data[22:], param) || !bytes.HasSuffix(c.Data, token) {
			t.Fatal("properties changed", err)
		}
	})
}

// GPCS v2.3.1 §11.4.3.1 tables 11-36 and 11-37. A full record must
// have one kind even if multiple kinds were requested.
func TestStatusRecordKind(t *testing.T) {
	for _, raw := range []string{
		"e30e4f05a0000000039f700101cf0181",
		"e3124f05a0000000039f700101c405a000000001",
	} {
		q := StatusQuery{Scope: Applications | LoadFiles}
		r := apdu.Response{SW: 0x6310, Data: testutil.Hex(raw)}
		if entries, more, err := q.Parse(r); !errors.Is(err, registry.ErrStatus) || entries != nil || more {
			t.Errorf("mixed record %s: %v", raw, err)
		}
	}
	// Deployed cards (GPCS v2.2.1 table 11-36) return tag CE on ISD/application records.
	isd := StatusQuery{Scope: Issuer}
	entries, more, err := isd.Parse(apdu.Response{SW: 0x9000, Data: testutil.Hex(
		"e32a4f08a0000001510000009f700107c5039efe80c407a0000000620001ce020100cc08a000000151000000")})
	if err != nil || more || len(entries) != 1 || !bytes.Equal(entries[0].Version, []byte{1, 0}) {
		t.Fatalf("ISD record with CE version: %+v, more=%v, err=%v", entries, more, err)
	}
}
