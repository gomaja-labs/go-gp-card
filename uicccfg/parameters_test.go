package uicccfg

import (
	"bytes"
	"errors"
	"testing"

	"github.com/gomaja-labs/go-gp-card/internal/testutil"
	"github.com/gomaja-labs/go-uicc/aid"
	"github.com/gomaja-labs/go-uicc/bertlv"
)

const simWire = "c900ef0eca0c01ff01080000070003b00001"
const uiccWire = "c9020102ef0ac7027fffc80400008000ea17800f01081001017f0702011603b000010881040001ff00"

func toolkit() Toolkit {
	return Toolkit{Priority: 1, Timers: 8, Channels: 7, TARs: []aid.TAR{aid.TARADF}}
}

func TestParameters(t *testing.T) {
	small, large := uint32(32767), uint32(32768)
	tk := toolkit()
	tk.Menu = []MenuItem{{1, 127}}
	tk.MaxText = 16
	tk.MSL = []byte{1, 0x16}
	tk.Services = 8
	u := Parameters{Application: []byte{1, 2}, System: &System{Volatile: &small, NonVolatile: &large}, UICC: &UICC{Toolkit: &tk, Access: []Access{{Domain: []byte{0xff}}}}}
	s := Parameters{System: &System{SIM: &SIM{Domain: []byte{0xff}, Toolkit: toolkit()}}}
	for _, tc := range []struct {
		p    Parameters
		wire string
	}{{Parameters{}, "c900"}, {s, simWire}, {u, uiccWire}, {Parameters{UICC: &UICC{}}, "c900ea00"}} {
		b, err := tc.p.MarshalBinary()
		if err != nil || !bytes.Equal(b, testutil.Hex(tc.wire)) {
			t.Errorf("want %s got %x %v", tc.wire, b, err)
		}
		parsed, err := Parse(b)
		if err != nil {
			t.Fatal(err)
		}
		clear(b)
		again, err := parsed.MarshalBinary()
		if err != nil || !bytes.Equal(again, testutil.Hex(tc.wire)) {
			t.Errorf("round trip %x %v", again, err)
		}
	}
	load := Parameters{System: &System{Code: &large, Volatile: &small}}
	b, err := load.MarshalLoad()
	if err != nil || !bytes.Equal(b, testutil.Hex("ef0ac60400008000c7027fff")) {
		t.Fatal(b, err)
	}
	if _, err = ParseLoad(b); err != nil {
		t.Fatal(err)
	}
	if _, err = load.MarshalBinary(); err == nil {
		t.Fatal("C6 on install")
	}
	if _, err = u.MarshalLoad(); err == nil {
		t.Fatal("EA on load")
	}
	s.UICC = &UICC{}
	if _, err = s.MarshalBinary(); !errors.Is(err, ErrExclusive) {
		t.Fatal(err)
	}
}

func TestToolkitLimits(t *testing.T) {
	for _, change := range []func(*Toolkit){
		func(t *Toolkit) { t.Timers = 9 }, func(t *Toolkit) { t.Channels = 8 }, func(t *Toolkit) { t.Services = 9 }, func(t *Toolkit) { t.Priority = 0 },
		func(t *Toolkit) { t.TARs = nil }, func(t *Toolkit) { t.TARs = make([]aid.TAR, 86) }, func(t *Toolkit) { t.TARs = []aid.TAR{0x1000000} }, func(t *Toolkit) { t.TARs = []aid.TAR{1, 1} },
		func(t *Toolkit) { t.TARFromAID = true }, func(t *Toolkit) { t.MSL = []byte{0} }, func(t *Toolkit) { t.MSL = []byte{1} }, func(t *Toolkit) { t.MSL = []byte{1, 0xff} }, func(t *Toolkit) { t.MSL = []byte{1, 3} }, func(t *Toolkit) { t.MSL = []byte{2, 1} }, func(t *Toolkit) { t.MSL = []byte{255} },
		func(t *Toolkit) { t.Menu = []MenuItem{{1, 128}} }, func(t *Toolkit) { t.Menu = []MenuItem{{1, 7}, {2, 7}} },
	} {
		tk := toolkit()
		change(&tk)
		if _, err := (Parameters{UICC: &UICC{Toolkit: &tk}}).MarshalBinary(); err == nil {
			t.Errorf("accepted %+v", tk)
		}
	}
	tk := Toolkit{Priority: 255, TARFromAID: true, MSL: []byte{0x80, 1}, Menu: []MenuItem{{1, 0}, {2, 0}}}
	if _, err := (Parameters{UICC: &UICC{Toolkit: &tk}}).MarshalBinary(); err != nil {
		t.Fatal(err)
	}
}

func TestAccess(t *testing.T) {
	tk := toolkit()
	rules := []Access{{Domain: []byte{0}}, {AID: aid.ISDR, Domain: []byte{2, 0xff, 0xff, 15}, DAP: []byte{1, 2, 3, 4}}}
	p := Parameters{UICC: &UICC{Toolkit: &tk, ToolkitDAP: []byte{1, 2, 3, 4}, Access: rules, Administrative: rules}}
	raw, err := p.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	got, err := Parse(raw)
	if err != nil || len(got.UICC.Access) != 2 || got.UICC.Administrative[1].AID != aid.ISDR {
		t.Fatal(got, err)
	}
	for _, a := range [][]Access{
		{{}}, {{Domain: []byte{0, 1}}}, {{Domain: []byte{1}}}, {{Domain: []byte{2, 3}}}, {{Domain: []byte{2, 0, 0, 8}}}, {{Domain: []byte{2, 0, 0, 16}}}, {{Domain: []byte{0xff, 1}}},
		{{AID: "abcd", Domain: []byte{0}}}, {rules[0], rules[0]}, {rules[1], rules[1]},
	} {
		if _, err := (Parameters{UICC: &UICC{Access: a}}).MarshalBinary(); err == nil {
			t.Errorf("accepted %+v", a)
		}
	}
}

func TestRejectParameters(t *testing.T) {
	for _, s := range []string{"", "c900c900", "ea00", "c900ef02ea00", "c900ca00", "c900ef02ca00", "c900ea02c300", "c900ea028000", "c900ea03810100", "c900ef03c70100", "c900ef04c8028000", "c900ef04c6020001", "c900ef03800101", "c900ea03830100", "c900ef03cf0120", "c900ea0481008100", "c900ef0aca080100010100000000ea00"} {
		if _, err := Parse(testutil.Hex(s)); err == nil {
			t.Errorf("accepted %s", s)
		}
	}
	for _, tlv := range []bertlv.TLV{{Tag: 0xea}, {Tag: 0xca}, {Tag: 0xcf, Value: []byte{0x5f}}, {Tag: 0xcb, Value: []byte{1}}} {
		if _, err := (Parameters{System: &System{Extra: []bertlv.TLV{tlv}}}).MarshalBinary(); err == nil {
			t.Fatal(tlv)
		}
	}
}
func FuzzParameters(f *testing.F) {
	for _, s := range []string{simWire, uiccWire, "c900", "c900ea00", "c900ea0480020000", "ef04c6020000", "c900ef02ca00"} {
		f.Add(testutil.Hex(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		for _, load := range []bool{false, true} {
			parse, encode := Parse, Parameters.MarshalBinary
			if load {
				parse, encode = ParseLoad, Parameters.MarshalLoad
			}
			p, err := parse(b)
			if err != nil {
				continue
			}
			raw, err := encode(p)
			if err != nil {
				t.Fatal(err)
			}
			back, err := parse(raw)
			if err != nil {
				t.Fatal(err)
			}
			again, err := encode(back)
			if err != nil || !bytes.Equal(raw, again) {
				t.Fatal("unstable encoding", err)
			}
		}
	})
}

func TestMSLFields(t *testing.T) {
	for i := range 256 {
		spi := byte(i)
		for _, minSPI := range []byte{0, 1, 2, 4, 0x0d, 0x16, 0x1e} {
			want := i%4 >= int(minSPI%4) && i/4%2 >= int(minSPI/4%2) && i/8%4 >= int(minSPI/8%4)
			if AllowsSPI1([]byte{1, minSPI}, spi) != want {
				t.Fatal(i, minSPI)
			}
		}
	}
	if !AllowsSPI1(nil, 0) || AllowsSPI1([]byte{0x80}, 0xff) || AllowsSPI1([]byte{1}, 0xff) {
		t.Fatal("absent or unsupported MSL")
	}
}

func TestAdditionalParameters(t *testing.T) {
	p := Parameters{System: &System{Extra: []bertlv.TLV{
		{Tag: 0xcf, Value: []byte{0x93}}, {Tag: 0xcb, Value: []byte{1, 2}}, {Tag: 0xd7, Value: []byte{0, 32}},
		{Tag: 0xb0, Children: []bertlv.TLV{{Tag: 0x86, Value: []byte{1}}, {Tag: 0x87, Value: []byte{0, 2, 1, 2}}, {Tag: 0x88, Value: []byte{1}}}},
	}}, Control: []bertlv.TLV{{Tag: 0x42, Value: []byte{1}}}}
	raw, err := p.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := Parse(raw)
	if err != nil || len(parsed.System.Extra) != 4 || len(parsed.Control) != 1 {
		t.Fatal(parsed, err)
	}
	for _, s := range []string{"c900b6024200", "c900b606420101420102", "c900b603010101", "c900ef05b003880102", "c900ef06b00487020001", "c900ef08b006880101880100", "c900ef06c80400000001", simWire + "ea00", "c900ea0480020102", "c900ea0780050101010000", "c900ea09800701010100000000", "c900ea0a80080101010000000101", "c900ef0fca0d01ff01080000070003b0000100"} {
		if _, err := Parse(testutil.Hex(s)); err == nil {
			t.Fatal(s)
		}
	}
}

func TestCumulativeMemory(t *testing.T) {
	for _, tag := range []bertlv.Tag{0x82, 0x83} {
		for _, tc := range []struct {
			value string
			valid bool
		}{
			{"7fff", true}, {"8000", false}, {"ffff", false}, {"00007fff", true}, {"00008000", true}, {"0000ff", false},
		} {
			p := Parameters{System: &System{Extra: []bertlv.TLV{{Tag: tag, Value: testutil.Hex(tc.value)}}}}
			b, err := p.MarshalBinary()
			if (err == nil) != tc.valid {
				t.Errorf("%02x %s: %x %v", tag, tc.value, b, err)
			}
			if tc.valid {
				if _, err = Parse(b); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
}

// Directly target the nested single-octet lengths, so mutations do not
// need to keep an enclosing BER template intact to reach the parser.
func FuzzToolkit(f *testing.F) {
	for _, str := range []string{"01080000070003b00001", "01081001017f0702011603b0000108", "0100000000000000", "0000000000", "0001ff00", "05a000000001040200000800"} {
		f.Add(testutil.Hex(str))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 2048 {
			return
		}
		for _, sim := range []bool{false, true} {
			tk, err := readToolkit(data, sim)
			if err != nil {
				continue
			}
			if tk.Priority == 0 || tk.Timers > 8 || tk.Channels > 7 || tk.Services > 8 || tk.TARFromAID != (len(tk.TARs) == 0) {
				t.Fatal("invalid toolkit")
			}
			encoded, err := tk.encode(sim)
			if err != nil || !bytes.Equal(encoded, data) {
				t.Fatal("toolkit mismatch", err)
			}
		}
		if rules, err := readAccess(data); err == nil {
			wire, err := encodeAccess(rules)
			if err != nil || !bytes.Equal(wire, data) {
				t.Fatal("access mismatch", err)
			}
		}
	})
}

func TestFullTARList(t *testing.T) {
	tk := toolkit()
	tk.TARs = make([]aid.TAR, 85)
	for i := range tk.TARs {
		tk.TARs[i] = aid.TAR(0xb00001 + i)
	}
	params := Parameters{System: &System{SIM: &SIM{Toolkit: tk, Domain: []byte{0xff}}}}
	b, err := params.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	got, err := Parse(b)
	if err != nil || len(got.System.SIM.Toolkit.TARs) != 85 || got.System.SIM.Toolkit.TARs[84] != 0xb00055 {
		t.Fatal(err)
	}
	params.System.SIM.Toolkit.TARs = append(tk.TARs, 0xb00056)
	if _, err = params.MarshalBinary(); !errors.Is(err, ErrTAR) {
		t.Fatal(err)
	}
}
