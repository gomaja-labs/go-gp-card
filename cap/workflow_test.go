package cap

import (
	"bytes"
	"context"
	"testing"

	"github.com/gomaja-labs/go-gp-card/cmd"
	"github.com/gomaja-labs/go-gp-card/internal/testutil"
	"github.com/gomaja-labs/go-gp-card/keyset"
	"github.com/gomaja-labs/go-gp-card/scp03"
	"github.com/gomaja-labs/go-gp-card/uicccfg"
	"github.com/gomaja-labs/go-uicc/aid"
	"github.com/gomaja-labs/go-uicc/apdu"
)

type exchange struct {
	command, response string
}

type cardScript struct {
	t     *testing.T
	steps []exchange
}

func (s *cardScript) Transmit(_ context.Context, c apdu.Command) (apdu.Response, error) {
	s.t.Helper()
	if len(s.steps) == 0 {
		s.t.Fatal("unexpected command")
	}
	step := s.steps[0]
	s.steps = s.steps[1:]
	data, err := c.MarshalBinary()
	if err != nil || !bytes.Equal(data, testutil.Hex(step.command)) {
		s.t.Fatalf("wire APDU %x (%v), want %s", data, err, step.command)
	}
	return apdu.ParseResponse(testutil.Hex(step.response))
}

// TestSecureLoad replays a synthetic card transcript. The reference side
// encodes the components, TLVs, counters, ciphertext and MACs independently.
// Each response protects the single 00 confirmation (GPCS §§11.5.3, 11.6.3).
func TestSecureLoad(t *testing.T) {
	ctx := t.Context()
	tx := &cardScript{t: t, steps: []exchange{
		{"8050320008a0a1a2a3a4a5a6a700", "00010203040506070809320360b0b1b2b3b4b5b6b77aacc150129b1af59000"},
		{"8482330010b69f5b9d6c4d77df0eaf1e2b58e94a93", "9000"},
		{"84e602004893e88863b533096a5ecbacd303a8229383deb95db09dee5f4018563548e96f68aef33aeb8845a2d426b794a386442b5240daa5ff501eab189076c89f67c8851fb7c109b41f9db79200", "ff3cd44b9a007c78e38c24ab0375bdaf19d1ef5f19d625659000"},
		{"84e800005836ba772c2cf35f896b7711c040db3f144fc3218790f0a3ac2988c0acbe1bd42512cabf3ff129270c7ba716ca02e82185069036194df684e918e4a89c6a5a03b81a26f989b021b09635c4bd632c05c2493dc7f66d84091f4200", "2b743f13cbce76c8661578d7fd54904339841dc8e74af6aa9000"},
		{"84e80001589f213498f8906d62c8f0d29351718fb5e606e1e5b6dda3da0447dd1eff6b2836fb25119e9d8be39b6cb04e260fd3a8abc29f4a1fe5f219876bf6a12c8d391ea055a21407d612291378f1678692e9ad39a5858d5ce95762e600", "ff56d84ea639f5a0b55e4b1a3f71878e1cd40cfc11a370669000"},
		{"84e8800238850ffd420903e6e935c3e298420d6a7e5e49d25f8389d6bd9191b311a7ffd37a8e0868851e0e9140b2245ad473dac84480bfb53cd5fef8ca00", "2c556791f6b6962dfdd54e5f854b02d17713e89255fe93709000"},
		{"84e60c0038e660f81771b434515dc61da626ad3f0262047761ab8ade22cb38a3a70fc78273e2a9582fe7da96e4a4881fa300346ef41770131823edd12700", "a7dd09304fbfce11db5513226b265328f1b8a8afb92ee79f9000"},
	}}
	const domain aid.AID = "\xa0\x00\x00\x01\x51\x00\x00\x00"
	key := func(id byte, start int) keyset.Key {
		t.Helper()
		k, err := keyset.NewKey(id, keyset.AES, testutil.Sequence(112)[start:start+16])
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(k.Zero)
		return k
	}
	keys := keyset.KeySet{Version: 0x32, Keys: []keyset.Key{key(1, 0), key(2, 32), key(3, 64)}}
	s, err := scp03.New(scp03.Config{Keys: keys, Mode: scp03.S8, AID: domain, Level: scp03.CMAC | scp03.CDecryption | scp03.RMAC | scp03.REncryption})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Zero()
	send := func(c apdu.Command, err error) apdu.Response {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		r, err := tx.Transmit(ctx, c)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	init := send(s.InitializeUpdate(testutil.Hex("a0a1a2a3a4a5a6a7")))
	if err = s.Confirm(send(s.ExternalAuthenticate(init))); err != nil {
		t.Fatal(err)
	}
	manage := func(c apdu.Command, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		r, err := s.Transmit(ctx, tx, c, 88)
		if err != nil || r.SW != 0x9000 {
			t.Fatal(r.SW, err)
		}
		if receipt, err := cmd.ParseConfirmation(r.Data); err != nil || receipt != nil {
			t.Fatal(receipt, err)
		}
	}
	file, err := Parse(components(2, false).zip())
	if err != nil {
		t.Fatal(err)
	}
	digest := file.LFDBHash()
	proof, err := NewAESDAP(domain, key(1, 96), digest[:])
	if err != nil {
		t.Fatal(err)
	}
	material, err := file.BuildLoadFile(LoadOptions{DAPs: []DAP{proof}})
	if err != nil {
		t.Fatal(err)
	}
	blocks, err := Split(material, 64)
	if err != nil || len(blocks) != 3 {
		t.Fatal(len(blocks), err)
	}
	manage(cmd.InstallForLoad(cmd.LoadRequest{LoadFile: file.AID, Domain: domain, Hash: digest[:]}))
	for _, b := range blocks {
		manage(cmd.Load(b.Number, b.Last, b.Data))
	}
	tk := uicccfg.Toolkit{Priority: 1, Timers: 8, Channels: 7, TARs: []aid.TAR{0xb00001}}
	manage(cmd.InstallForInstallAndMakeSelectable(cmd.InstallRequest{
		LoadFile: file.AID, Module: file.Applets[0].AID, Instance: "\xa0\x00\x00\x00\x01\x02",
		Parameters: uicccfg.Parameters{UICC: &uicccfg.UICC{Toolkit: &tk}},
	}))
	if len(tx.steps) != 0 {
		t.Fatalf("%d unused exchanges", len(tx.steps))
	}
}
