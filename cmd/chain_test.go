package cmd

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/gomaja-labs/go-gp-card/internal/testutil"
	"github.com/gomaja-labs/go-gp-card/keyset"
	"github.com/gomaja-labs/go-gp-card/uicccfg"
	"github.com/gomaja-labs/go-uicc/apdu"
)

type transmitter func(apdu.Command) (apdu.Response, error)

func (fn transmitter) Transmit(_ context.Context, c apdu.Command) (apdu.Response, error) {
	return fn(c)
}

func TestGetDataKeyInfoCorrectLe(t *testing.T) {
	data := testutil.Hex("e006c00401328820")
	commands := []string{"80ca00e000", "80ca00e008"}
	calls := 0
	tx := transmitter(func(c apdu.Command) (apdu.Response, error) {
		if calls >= len(commands) {
			t.Fatal("unexpected retry")
		}
		checkWire(t, c, commands[calls])
		calls++
		if calls == 1 {
			return apdu.Response{SW: 0x6c08}, nil
		}
		return apdu.Response{Data: data, SW: 0x9000}, nil
	})
	r, err := Transmit(t.Context(), tx, GetDataKeyInfo(), 0)
	if err != nil || calls != 2 || r.SW != 0x9000 || !bytes.Equal(r.Data, data) {
		t.Fatalf("calls=%d, response=%+v, error=%v", calls, r, err)
	}
}

func TestLongCommands(t *testing.T) {
	token := testutil.Sequence(384)
	r := keyRequest(t, keyset.PSKTLS, 256)
	r.Keys.Version = 0x40
	r.AllowChaining = true
	put, err := PutKey(r)
	if err != nil || !bytes.HasPrefix(put.Data, testutil.Hex("4085820103820100")) {
		t.Fatal("PSK lengths", err)
	}
	load, err := InstallForLoad(LoadRequest{LoadFile: pkg, Hash: make([]byte, 32), Token: token, AllowChaining: true})
	if err != nil {
		t.Fatal(err)
	}
	inst, err := InstallForInstallAndMakeSelectable(InstallRequest{LoadFile: pkg, Instance: app, Parameters: uicccfg.Parameters{Application: token}, AllowChaining: true})
	if err != nil || !bytes.Contains(inst.Data, testutil.Hex("820184c9820180")) {
		t.Fatal("install length", err)
	}
	del, err := Delete(DeleteRequest{Target: app, Token: token, AllowChaining: true})
	if err != nil || !bytes.Contains(del.Data, testutil.Hex("9e820180")) {
		t.Fatal(err)
	}
	for _, c := range []apdu.Command{put, load, inst, del} {
		if len(c.Data) <= 255 {
			t.Fatal("not a long command")
		}
		var sent []byte
		tx := transmitter(func(part apdu.Command) (apdu.Response, error) {
			if part.INS != c.INS || part.P2 != c.P2 || len(part.Data) > 128 || part.Extended {
				t.Fatal("invalid fragment")
			}
			sent = append(sent, part.Data...)
			if len(sent) < len(c.Data) {
				if part.P1 != c.P1|0x80 {
					t.Fatal("missing continuation")
				}
				return apdu.Response{SW: 0x9000}, nil
			}
			if part.P1 != c.P1 {
				t.Fatal("missing final")
			}
			return apdu.Response{SW: 0x9000, Data: []byte{0}}, nil
		})
		out, err := Transmit(t.Context(), tx, c, 128)
		if err != nil || !bytes.Equal(sent, c.Data) || !bytes.Equal(out.Data, []byte{0}) {
			t.Fatal(err)
		}
	}
	if _, err := InstallForLoad(LoadRequest{LoadFile: pkg, Hash: make([]byte, 32), Token: make([]byte, 65535), AllowChaining: true}); !errors.Is(err, apdu.ErrLength) {
		t.Fatal(err)
	}
	if _, err := Delete(DeleteRequest{Target: app, Token: token}); err == nil {
		t.Fatal("long command without opt-in")
	}
	r.Keys.Keys[0] = testKey(t, 1, keyset.PSKTLS, 65535)
	if _, err = PutKey(r); err == nil {
		t.Fatal("oversized PSK")
	}
	if _, err = Transmit(t.Context(), nil, apdu.Command{CLA: 0x84}, 255); !errors.Is(err, apdu.ErrChannel) {
		t.Fatal("protected command in plain exchange")
	}
}

func TestLargePutKeyResponse(t *testing.T) {
	for _, n := range []int{85, 86, 127, 128, 129} {
		p, err := ParsePutKeyResponse(append([]byte{0x30}, make([]byte, 3*n)...))
		if (err == nil) != (n <= 128) || err == nil && len(p.Checks) != n {
			t.Fatal(n, err)
		}
	}
}
