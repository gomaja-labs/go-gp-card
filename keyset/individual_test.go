package keyset

import (
	"testing"

	"github.com/gomaja-labs/go-gp-card/internal/testutil"
)

const individual = "e11ab71082010183013296010097020001980104b906800188810120"

func TestIndividual(t *testing.T) {
	k, err := ParseIndividualKey(testutil.Hex(individual))
	if err != nil || k.ID != 1 || k.Version != 0x32 || k.Access == nil || *k.Access != 0 || k.Purpose == nil || *k.Purpose != 1 || len(k.Details) != 1 || len(k.Components) != 1 || k.Components[0].Type != AES || k.Components[0].Length != 32 {
		t.Fatal(k, err)
	}
	for _, s := range []string{"e100", "e108b706820101830101", "e110b706820101830101b9068001f0810101", "e110b706820101830101b906800188850101", "e110b706820101830101b906800188810100"} {
		if _, err := ParseIndividualKey(testutil.Hex(s)); err == nil {
			t.Fatal(s)
		}
	}
}
func FuzzIndividualKey(f *testing.F) {
	for _, s := range []string{individual, "e110b706820101830101b9068001f0850101", "e111b706820101830101b9078001a181020100", "e100"} {
		f.Add(testutil.Hex(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		k, err := ParseIndividualKey(b)
		if err == nil {
			for _, c := range k.Components {
				if c.Type != ParameterReference && c.Length == 0 {
					t.Fatal(c)
				}
			}
		}
	})
}

func TestIndividualParameterReferences(t *testing.T) {
	for _, test := range []struct {
		fields string
		want   int
	}{
		{"b9068001b0810140b9068001f0850100", 0},
		{"b9068001b1810120b9078001f08502c010", 0xc010},
		{"b9068001b9810120b9078001f08502fffe", 0xfffe},
		{"b9068001b0810140b9078001f085020001", -1},
		{"b9068001b0810140b9068001f08501c1", -1},
		{"b9068001f0850100", -1},
		{"b906800188810110b9068001f0850100", -1},
		{"b9068001b1810120b9068001b2810101", -1},
	} {
		b := testutil.Hex("e100b706820101830132" + test.fields)
		b[1] = byte(len(b) - 2)
		k, err := ParseIndividualKey(b)
		if test.want < 0 {
			if err == nil {
				t.Errorf("accepted %s", test.fields)
			}
		} else if err != nil || len(k.Components) != 2 || int(k.Components[1].Reference) != test.want {
			t.Errorf("%s: %v %v", test.fields, k, err)
		}
	}
}
