package keyset

import (
	"errors"
	"reflect"
	"testing"

	"github.com/gomaja-labs/go-gp-card/internal/testutil"
)

// Response data from C2T silicon. The transport status word is separate.
const (
	isdrE0 = "E030C00403328820C00402328820C00401328820C00402408010C00401408510C00403018810C00402018810C00401018810"
	isdE0  = "E024C00403028810C00402028810C00401028810C00403018010C00402018010C00401018010"
)

func TestC2TKeyInfo(t *testing.T) {
	type row struct {
		id       byte
		version  KeyVersionNumber
		kind     KeyType
		length   int
		protocol Protocol
	}
	for _, tc := range []struct {
		name, data string
		want       []row
	}{
		{"ISD-R A0000005591010FFFFFFFF8900000100", isdrE0, []row{
			{3, 0x32, AES, 32, SCP03}, {2, 0x32, AES, 32, SCP03}, {1, 0x32, AES, 32, SCP03},
			{2, 0x40, DES, 16, SCP81}, {1, 0x40, PSKTLS, 16, SCP81},
			{3, 1, AES, 16, SCP80}, {2, 1, AES, 16, SCP80}, {1, 1, AES, 16, SCP80},
		}},
		{"GP-ISD A000000151000000", isdE0, []row{
			{3, 2, AES, 16, SCP80}, {2, 2, AES, 16, SCP80}, {1, 2, AES, 16, SCP80},
			{3, 1, DES, 16, SCP80}, {2, 1, DES, 16, SCP80}, {1, 1, DES, 16, SCP80},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseKeyInfo(testutil.Hex(tc.data))
			if err != nil || len(got) != len(tc.want) {
				t.Fatalf("entries=%v err=%v", got, err)
			}
			for i, x := range got {
				if len(x.Components) != 1 || x.Extended {
					t.Fatal(x)
				}
				c := x.Components[0]
				if r := (row{x.ID, x.Version, c.Type, c.Length, x.Version.Protocol()}); r != tc.want[i] {
					t.Errorf("entry %d got %+v want %+v", i, r, tc.want[i])
				}
			}
		})
	}
}

func TestKeyInfoFormats(t *testing.T) {
	for _, tc := range []struct {
		data string
		want KeyInfo
	}{
		{"e008c0060130a003a100", KeyInfo{ID: 1, Version: 0x30, Components: []Component{{0xa0, 3}, {0xa1, 0}}}},
		{"e011c00f0130ffa00003ffa101000201020104", KeyInfo{ID: 1, Version: 0x30, Components: []Component{{0xa0, 3}, {0xa1, 256}}, Extended: true, Usage: []byte{1, 2}, Access: []byte{4}}},
		{"e00ac0080101ff8800100000", KeyInfo{ID: 1, Version: 1, Components: []Component{{AES, 16}}, Extended: true}},
	} {
		b := testutil.Hex(tc.data)
		got, err := ParseKeyInfo(b)
		clear(b)
		if err != nil || len(got) != 1 || !reflect.DeepEqual(got[0], tc.want) {
			t.Errorf("%s got=%+v err=%v", tc.data, got, err)
		}
	}
	if got, err := ParseKeyInfo([]byte{0xe0, 0}); err != nil || len(got) != 0 {
		t.Fatal(got, err)
	}
	for _, s := range []string{"", "c00401018810", "e006c10401018810", "e006c004010188", "e005c003010188", "e007c0050101881000", "e006c0040101ff88", "e008c00601018810ff88", "e00ac0080101ff8800000000", "e00ac0080101ff8880000000", "e00ac0080101ff8800100300", "e00ac0080101ff8800100001", "e00bc0090101ff880010000000", "e00cc00401018810c00401018810", "e0009000"} {
		if _, err := ParseKeyInfo(testutil.Hex(s)); !errors.Is(err, ErrKeyInfo) {
			t.Errorf("accepted %s (%v)", s, err)
		}
	}
}

func TestVersion(t *testing.T) {
	for v, p := range map[KeyVersionNumber]Protocol{
		0: Unknown, 1: SCP80, 0x0f: SCP80, 0x10: Unknown,
		0x1f: Unknown, 0x20: SCP02, 0x21: SCP02, 0x2e: SCP02, 0x2f: SCP02,
		0x30: SCP03, 0x3f: SCP03, 0x40: SCP81, 0x4f: SCP81,
		0x50: Unknown, 0x70: Unknown, 0xff: Unknown,
	} {
		if v.Protocol() != p {
			t.Errorf("%x got %s want %s", v, v.Protocol(), p)
		}
	}
}

func FuzzKeyInfo(f *testing.F) {
	f.Add(keyRecord("b040f0c001"))
	f.Add(keyRecord("ffb10030fff0e0010000"))
	for _, s := range []string{isdrE0, isdE0, "e000", "e00ac0080101ff8800100000", "e011c00f0130ffa00003ffa101000201020104", "e0800000"} {
		f.Add(testutil.Hex(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		entries, err := ParseKeyInfo(b)
		if err != nil {
			return
		}
		for _, e := range entries {
			if len(e.Components) == 0 || len(e.Usage) > 2 || len(e.Access) > 1 {
				t.Fatal(e)
			}
			for _, c := range e.Components {
				if c.Type == 0xff || c.Length < 0 || c.Length > 65535 || c.Type != ParameterReference && (c.Length > 32767 || !e.Extended && c.Length > 255) {
					t.Fatal(c)
				}
			}
		}
	})
}

func TestParameterReferences(t *testing.T) {
	// In E0 the key parameter reference replaces the length field.
	// Its own high bit specifies its width, even in a basic template.
	for _, tc := range []struct {
		fields string
		want   int
		ext    bool
	}{
		{"b040f000", 0, false},
		{"b142f07f", 0x7f, false},
		{"b840f0c001", 0xc001, false},
		{"b920f0ffff", 0xffff, false},
		{"ffb00060fff0010000", 1, true},
		{"ffb10030fff0e0010000", 0xe001, true},
	} {
		b := keyRecord(tc.fields)
		keys, err := ParseKeyInfo(b)
		if err != nil || len(keys) != 1 || keys[0].Extended != tc.ext || len(keys[0].Components) != 2 || keys[0].Components[1] != (Component{ParameterReference, tc.want}) {
			t.Errorf("%s: %+v %v", tc.fields, keys, err)
		}
	}
	for _, s := range []string{"b03f", "b141", "b882", "b943", "b040f0", "b040f0ff", "b040b201", "b040f001f001", "8810f000", "f001", "ffb00040fff0c00000", "ffb00000fff0000000"} {
		if _, err := ParseKeyInfo(keyRecord(s)); !errors.Is(err, ErrKeyInfo) {
			t.Errorf("accepted %s: %v", s, err)
		}
	}
}

func keyRecord(fields string) []byte {
	components := testutil.Hex(fields)
	return append([]byte{0xe0, byte(len(components) + 4), 0xc0, byte(len(components) + 2), 1, 0x32}, components...)
}
