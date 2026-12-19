package scp02

import (
	"bytes"
	"context"
	"crypto/sha256"
	"testing"

	"github.com/gomaja-labs/go-gp-card/internal/testutil"
	"github.com/gomaja-labs/go-uicc/apdu"
)

type collector []byte

func (b *collector) Transmit(_ context.Context, c apdu.Command) (apdu.Response, error) {
	*b = append(*b, c.Data...)
	return apdu.Response{SW: 0x9000}, nil
}

func TestChainedExchange(t *testing.T) {
	v := vectors[0]
	s := begin(t, config(t, v))
	if _, err := s.ExternalAuthenticate(apdu.Response{SW: 0x9000, Data: hexBytes(v.update)}); err != nil {
		t.Fatal(err)
	}
	if err := s.Confirm(apdu.Response{SW: 0x9000}); err != nil {
		t.Fatal(err)
	}
	var sent collector
	c := apdu.Command{CLA: 0x80, INS: 0xe6, P1: 0x0c, Le: 256, Data: testutil.Sequence(296)}
	r, err := s.Transmit(t.Context(), &sent, c, 100)
	sum := sha256.Sum256(sent)
	if err != nil || r.SW != 0x9000 || !bytes.Equal(sum[:], hexBytes("90d9c69b565518fbb4dfc0f3c31c47fabde1e5dfebd69d0793a6a8f2ef1f5817")) {
		t.Fatalf("wrong chained exchange %x %v", sum, err)
	}
}
