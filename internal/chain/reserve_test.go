package chain

import (
	"bytes"
	"testing"
	"testing/synctest"

	"github.com/gomaja-labs/go-uicc/aid"
	"github.com/gomaja-labs/go-uicc/apdu"
	"github.com/gomaja-labs/go-uicc/card"
	"github.com/gomaja-labs/go-uicc/sim"
)

func TestCardExclusivity(t *testing.T) {
	for _, tc := range []struct {
		name string
		cmd  apdu.Command
		want []byte
	}{
		{"GET RESPONSE", apdu.Command{CLA: 0x80, INS: 0xca, Le: 1}, []byte{0xca, 0xc0, 0xf2}},
		{"P1 fragments", apdu.Command{CLA: 0x80, INS: 0xe6, Data: []byte{1, 2, 3}}, []byte{0xe6, 0xe6, 0xf2}},
		{"correct Le", apdu.Command{CLA: 0x80, INS: 0xca, Le: 3}, []byte{0xca, 0xca, 0xf2}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx := t.Context()
				chip := sim.New()
				id := aid.AID("test-app")
				err := chip.AddADF(id, transmit(func(c apdu.Command) (apdu.Response, error) {
					switch {
					case c.INS == 0xe6:
						return apdu.Response{SW: 0x9000}, nil
					case c.Le == 3:
						return apdu.Response{SW: 0x6c02}, nil
					default:
						return apdu.Response{SW: 0x9000, Data: []byte{1, 2}}, nil
					}
				}))
				if err != nil {
					t.Fatal(err)
				}
				var other *card.Channel
				var order []byte
				done := make(chan error, 1)
				session := card.NewSession(transmit(func(c apdu.Command) (apdu.Response, error) {
					r, err := chip.Transmit(ctx, c)
					if other != nil {
						order = append(order, c.INS)
						if len(order) == 1 {
							// Queue a different channel while the first APDU still owns the gate.
							go func() {
								_, err := other.Transmit(ctx, apdu.Status())
								done <- err
							}()
							synctest.Wait()
						}
					}
					return r, err
				}), card.Options{})
				selectApp, err := apdu.SelectAID(id)
				if err != nil {
					t.Fatal(err)
				}
				if r, err := session.Transmit(ctx, selectApp); err != nil || r.SW != 0x9000 {
					t.Fatal(r, err)
				}
				other, err = session.OpenChannel(ctx)
				if err != nil {
					t.Fatal(err)
				}
				r, err := Send(ctx, session, tc.cmd, 2, 0)
				if otherErr := <-done; otherErr != nil || err != nil || r.SW != 0x9000 || !bytes.Equal(order, tc.want) {
					t.Fatalf("INS order %x, reply %+v, errors %v, %v", order, r, err, otherErr)
				}
				if tc.cmd.INS == 0xca && !bytes.Equal(r.Data, []byte{1, 2}) {
					t.Fatalf("lost response %x", r.Data)
				}
			})
		})
	}
}
