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
		{"84e602004893e88863b533096a5ecbacd303a82293632ce0f11b98b799805b38484e55d4e745197920686747fbc7e6843c4d82c662b4c661c5f622befde6aa0d921491b582bc21fddde97a420c00", "ff3cd44b9a007c78e38c24ab0375bdaf8a0655986cd52f0c9000"},
		{"84e8000058309700447eee95ca0f2b8e01585c1d42aed660965363a4a0e384fe6880f690da275fe7cf32e1e76286da8967b0cdf4936c92f4a6873587e3eb72a7fe87a6f0b430535c34bf3b597fb519481376467f17cfaa37967365e9be00", "2b743f13cbce76c8661578d7fd549043eb06e16854b1f2139000"},
		{"84e8000158cc7c8bf31c145dbcd4a9bd07fc3208a1054060245e6c4ea079ae251cdb5d447547c607e605ee87657a781e9564dcd3cd4cdddd2e78956ecbdd26c937754c9cdbf280445362b594700361503e31aa5a700fb524f2383f9d8700", "ff56d84ea639f5a0b55e4b1a3f71878e0a79ebbf31c6e2959000"},
		{"84e88002382b83f245cc77fe920de1a9295b1d1475ee997f9c154452483ed2e7611d49ac48c653b85a412c92e68d657ceb3216c2fb47ce38229f63236600", "2c556791f6b6962dfdd54e5f854b02d13cd85621aedd1faf9000"},
		{"84e60c0038e660f81771b434515dc61da626ad3f0262047761ab8ade22cb38a3a70fc78273e2a9582fe7da96e4a4881fa300346ef4456256b7cb830b6000", "a7dd09304fbfce11db5513226b265328a200c561e18d433f9000"},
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
