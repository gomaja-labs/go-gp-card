package chain

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/gomaja-labs/go-gp-card/internal/testutil"
	"github.com/gomaja-labs/go-uicc/apdu"
)

type transmit func(apdu.Command) (apdu.Response, error)

func (fn transmit) Transmit(_ context.Context, c apdu.Command) (apdu.Response, error) { return fn(c) }

func TestFragments(t *testing.T) {
	for _, ins := range []byte{0xd8, 0xe4, 0xe6} {
		for _, limit := range []int{8, 16, 100, 255} {
			for _, n := range []int{8, 9, 16, 17, 18, 99, 101, 255, 256, 257, 300, 510, 511, 65535} {
				data := testutil.Sequence(n)
				c := apdu.Command{CLA: 0xe1, INS: ins, P1: 1, P2: 4, Data: bytes.Clone(data), Le: 256}
				var sent []byte
				tx := transmit(func(got apdu.Command) (apdu.Response, error) {
					if got.Extended || got.CLA != c.CLA || got.INS != c.INS || got.P1&127 != 1 || got.P2 != 4 || len(got.Data) < 1 || len(got.Data) > limit || got.Le != 256 {
						t.Fatalf("invalid fragment %+v", got)
					}
					sent = append(sent, got.Data...)
					if last := got.P1&128 == 0; last != (len(sent) == n) || last && len(got.Data) < 8 {
						t.Fatal("MAC split", n, limit)
					}
					clear(got.Data)
					return apdu.Response{SW: 0x9000}, nil
				})
				r, err := Send(t.Context(), tx, c, limit, 8)
				if err != nil || r.SW != 0x9000 || !bytes.Equal(sent, data) || !bytes.Equal(c.Data, data) {
					t.Fatal(n, limit, err)
				}
			}
		}
	}
}

func TestRejectFragments(t *testing.T) {
	base := apdu.Command{CLA: 0x80, INS: 0xd8, Le: 256, Data: testutil.Sequence(300)}
	bad := errors.New("transport failed")
	tx := transmit(func(apdu.Command) (apdu.Response, error) {
		t.Fatal("invalid command sent")
		return apdu.Response{}, nil
	})
	for _, c := range []apdu.Command{{INS: 0xe8, Data: base.Data}, {INS: 0xe2, Data: base.Data}, {INS: 0xe6, P1: 0x80}, {Extended: true}, {Le: 257}, {Le: -1}, {INS: 0xd8, Data: make([]byte, 65536)}} {
		if _, err := Send(t.Context(), tx, c, 0, 0); err == nil {
			t.Fatal("invalid command accepted")
		}
	}
	for _, n := range []int{-1, 1, 7, 256} {
		if _, err := Send(t.Context(), tx, base, n, 8); err == nil {
			t.Fatal(n)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := Send(ctx, tx, base, 128, 8); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := Send(t.Context(), nil, base, 128, 8); err == nil {
		t.Fatal("nil transmitter")
	}
	for _, r := range []apdu.Response{{SW: 0x9000, Data: []byte{1}}, {SW: 0x6985}, {SW: 0x6100}, {SW: 0x9000, Data: make([]byte, 257)}} {
		calls := 0
		send := transmit(func(apdu.Command) (apdu.Response, error) { calls++; return r, nil })
		if out, err := Send(t.Context(), send, base, 100, 8); err == nil || calls != 1 || len(out.Data) > 0 {
			t.Fatal(calls, err)
		}
	}
	if _, err := Send(t.Context(), transmit(func(apdu.Command) (apdu.Response, error) { return apdu.Response{}, bad }), base, 0, 0); !errors.Is(err, bad) {
		t.Fatal(err)
	}
}

func TestGetResponse(t *testing.T) {
	for ch := range 20 {
		c, err := (apdu.Command{CLA: 0x80, INS: 0xca, Le: 256}).WithChannel(ch)
		if err != nil {
			t.Fatal(err)
		}
		call := 0
		tx := transmit(func(c apdu.Command) (apdu.Response, error) {
			call++
			if apdu.Channel(c.CLA) != ch {
				t.Fatal("channel lost")
			}
			if call > 1 && (c.INS != 0xc0 || c.CLA&0x80 != 0 || c.Le != []int{0, 0, 256, 3}[call]) {
				t.Fatal(c)
			}
			return apdu.Response{SW: []apdu.StatusWord{0, 0x6100, 0x6103, 0x9000}[call], Data: []byte{byte(call)}}, nil
		})
		r, err := Send(t.Context(), tx, c, 0, 0)
		if err != nil || r.SW != 0x9000 || !bytes.Equal(r.Data, []byte{1, 2, 3}) {
			t.Fatal(r, err)
		}
	}
	n := 0
	tx := transmit(func(apdu.Command) (apdu.Response, error) { n++; return apdu.Response{SW: 0x6100}, nil })
	if _, err := Send(t.Context(), tx, apdu.Command{}, 0, 0); err == nil || n > 257 {
		t.Fatal("unbounded GET RESPONSE")
	}
}

func TestCorrectLeOnce(t *testing.T) {
	for _, tc := range []struct {
		name      string
		c         apdu.Command
		response  apdu.Response
		corrected int
	}{
		{"case 2", apdu.Command{Le: 256}, apdu.Response{SW: 0x6c12}, 18},
		{"zero means 256", apdu.Command{Le: 4}, apdu.Response{SW: 0x6c00}, 256},
		{"same length", apdu.Command{Le: 1}, apdu.Response{SW: 0x6c01}, 1},
		{"case 1", apdu.Command{}, apdu.Response{SW: 0x6c01}, 0},
		{"case 3", apdu.Command{Data: []byte{1}}, apdu.Response{SW: 0x6c01}, 0},
		{"case 4", apdu.Command{Le: 256, Data: []byte{1}}, apdu.Response{SW: 0x6c01}, 0},
		{"data returned", apdu.Command{Le: 4}, apdu.Response{SW: 0x6c01, Data: []byte{0}}, 0},
		{"other status", apdu.Command{Le: 4}, apdu.Response{SW: 0x6700}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			original := tc.c
			original.CLA, original.INS, original.P1, original.P2 = 0xc3, 0xca, 0x9f, 0x7f
			want := []int{original.Le}
			if tc.corrected != 0 {
				want = append(want, tc.corrected)
			}
			calls := 0
			tx := transmit(func(c apdu.Command) (apdu.Response, error) {
				if calls >= len(want) || c.Le != want[calls] || c.CLA != original.CLA || c.INS != original.INS ||
					c.P1 != original.P1 || c.P2 != original.P2 || !bytes.Equal(c.Data, original.Data) {
					t.Fatalf("unexpected call %d: %+v", calls+1, c)
				}
				calls++
				return tc.response, nil
			})
			r, err := Send(t.Context(), tx, original, 0, 0)
			if err != nil || calls != len(want) || r.SW != tc.response.SW || !bytes.Equal(r.Data, tc.response.Data) {
				t.Fatalf("calls=%d, response=%+v, error=%v", calls, r, err)
			}
		})
	}
}

func TestCorrectLeDuringGetResponse(t *testing.T) {
	want := []struct {
		ins   byte
		le    int
		reply apdu.Response
	}{
		{0xca, 256, apdu.Response{SW: 0x6100, Data: []byte{1}}},
		{0xc0, 256, apdu.Response{SW: 0x6c02}},
		{0xc0, 2, apdu.Response{SW: 0x6101, Data: []byte{2, 3}}},
		{0xc0, 1, apdu.Response{SW: 0x9000, Data: []byte{4}}},
	}
	i := 0
	tx := transmit(func(c apdu.Command) (apdu.Response, error) {
		if i >= len(want) || c.INS != want[i].ins || c.Le != want[i].le || apdu.Channel(c.CLA) != 3 {
			t.Fatalf("unexpected call %d: %+v", i, c)
		}
		i++
		return want[i-1].reply, nil
	})
	r, err := Send(t.Context(), tx, apdu.Command{CLA: 0x83, INS: 0xca, Le: 256}, 0, 0)
	if err != nil || r.SW != 0x9000 || i != len(want) || !bytes.Equal(r.Data, []byte{1, 2, 3, 4}) {
		t.Fatalf("calls=%d, response=%+v, error=%v", i, r, err)
	}
}

func TestCorrectLeFailures(t *testing.T) {
	// A status returned alongside an I/O failure cannot authorize a retry.
	removed := errors.New("reader disconnected")
	attempts := 0
	broken := transmit(func(apdu.Command) (apdu.Response, error) {
		attempts++
		return apdu.Response{SW: 0x6c04}, removed
	})
	if _, err := Send(t.Context(), broken, apdu.Command{INS: 0xca, Le: 256}, 0, 0); attempts != 1 || !errors.Is(err, removed) {
		t.Fatalf("ambiguous response: attempts=%d, error=%v", attempts, err)
	}
	for _, cancelFirst := range []bool{false, true} {
		ctx, cancel := context.WithCancel(t.Context())
		failure := errors.New("card removed")
		calls := 0
		tx := transmit(func(apdu.Command) (apdu.Response, error) {
			calls++
			if calls == 1 {
				if cancelFirst {
					cancel()
				}
				return apdu.Response{SW: 0x6c04}, nil
			}
			return apdu.Response{}, failure
		})
		_, err := Send(ctx, tx, apdu.Command{INS: 0xca, Le: 256}, 0, 0)
		cancel()
		if cancelFirst && (calls != 1 || !errors.Is(err, context.Canceled)) ||
			!cancelFirst && (calls != 2 || !errors.Is(err, failure)) {
			t.Fatalf("cancelFirst=%v, calls=%d, error=%v", cancelFirst, calls, err)
		}
	}
}

func FuzzChain(f *testing.F) {
	f.Add(testutil.Sequence(513), byte(128), byte(16))
	f.Add([]byte{}, byte(0), byte(0))
	f.Fuzz(func(t *testing.T, b []byte, limit, mac byte) {
		if len(b) > 4096 {
			return
		}
		var data []byte
		c := apdu.Command{CLA: 0x80, INS: 0xe6, Data: b, Le: 256}
		_, err := Send(t.Context(), transmit(func(part apdu.Command) (apdu.Response, error) {
			data = append(data, part.Data...)
			if len(part.Data) > 255 || limit != 0 && len(part.Data) > int(limit) || part.P1 == 0 && len(part.Data) < int(mac) {
				t.Fatal("fragment length")
			}
			return apdu.Response{SW: 0x9000}, nil
		}), c, int(limit), int(mac))
		if err == nil && !bytes.Equal(data, b) || err != nil && len(data) != 0 {
			t.Fatal("partial output")
		}
	})
}

// Each octet is the Le requested by a 6Cxx, first for GET DATA and
// then for each GET RESPONSE (TS 102 221 V18.4.0 §C.1.5).
func FuzzT0Response(f *testing.F) {
	f.Add(byte(0), []byte{8})
	f.Add(byte(3), []byte{1, 0xff, 0})
	f.Add(byte(4), []byte{0, 0, 2})
	f.Add(byte(19), make([]byte, 256))
	f.Fuzz(func(t *testing.T, number byte, lengths []byte) {
		if len(lengths) == 0 || len(lengths) > 256 {
			return
		}
		channel := int(number % 20)
		initial, err := (apdu.Command{CLA: 0x80, INS: 0xca, P2: 0xe0, Le: 256}).WithChannel(channel)
		if err != nil {
			t.Fatal(err)
		}
		var want []byte
		calls := 0
		tx := transmit(func(c apdu.Command) (apdu.Response, error) {
			i := calls / 2
			calls++
			if i >= len(lengths) || apdu.Channel(c.CLA) != channel || c.Case() != apdu.Case2S {
				t.Fatal("invalid case, channel or extra call", calls)
			}
			if i == 0 && (c.INS != 0xca || c.CLA != initial.CLA || c.P2 != 0xe0) ||
				i > 0 && (c.INS != 0xc0 || c.CLA&0x80 != 0 || c.P2 != 0) || c.P1 != 0 {
				t.Fatal("wrong T=0 command", calls)
			}
			if calls%2 == 1 {
				if c.Le != 256 {
					t.Fatal("changed initial Le", calls)
				}
				return apdu.Response{SW: 0x6c00 | apdu.StatusWord(lengths[i])}, nil
			}
			if byte(c.Le) != lengths[i] {
				t.Fatal("incorrect retry Le", calls)
			}
			part := bytes.Repeat([]byte{byte(i)}, c.Le)
			want = append(want, part...)
			sw := apdu.SWSuccess
			if i+1 < len(lengths) {
				sw = 0x6100
			}
			return apdu.Response{SW: sw, Data: part}, nil
		})
		got, err := Send(t.Context(), tx, initial, 0, 0)
		if err != nil || calls != 2*len(lengths) || got.SW != apdu.SWSuccess || !bytes.Equal(got.Data, want) {
			t.Fatalf("T=0 reassembly: calls=%d, length=%d, error=%v", calls, len(got.Data), err)
		}
	})
}

func TestRejectISOChaining(t *testing.T) {
	for _, ch := range []int{0, 3, 4, 19} {
		for _, ins := range []byte{0xd8, 0xe4, 0xe6} {
			c, err := (apdu.Command{CLA: 0x90, INS: ins}).WithChannel(ch)
			if err != nil {
				t.Fatal(err)
			}
			for _, size := range []int{1, 256} {
				if err := Check(c, size, 255, 0); !errors.Is(err, ErrChain) {
					t.Errorf("channel %d, INS %02x, size %d: %v", ch, ins, size, err)
				}
			}
		}
	}
}

func TestResponseBounds(t *testing.T) {
	for _, n := range []int{300, 65536, 65537} {
		data := testutil.Sequence(n)
		tx := transmit(func(apdu.Command) (apdu.Response, error) {
			return apdu.Response{SW: 0x9000, Data: data}, nil
		})
		r, err := Send(t.Context(), tx, apdu.Command{Le: 256}, 0, 0)
		if n > 65536 {
			if !errors.Is(err, ErrResponse) || len(r.Data) != 0 {
				t.Fatal("oversize response", err)
			}
		} else if err != nil || r.SW != 0x9000 || !bytes.Equal(r.Data, data) {
			t.Errorf("complete response of %d bytes: %v", n, err)
		}
	}
	// Only empty continuations consume the step budget, even when interleaved.
	for _, extra := range []int{0, 1} {
		calls := 0
		tx := transmit(func(apdu.Command) (apdu.Response, error) {
			calls++
			if calls <= 512 {
				r := apdu.Response{SW: 0x6101}
				if calls%2 == 0 {
					r.Data = []byte{1}
				}
				return r, nil
			}
			return apdu.Response{SW: 0x9000, Data: make([]byte, 65536-256+extra)}, nil
		})
		r, err := Send(t.Context(), tx, apdu.Command{Le: 1}, 0, 0)
		if calls != 513 || extra == 0 && (err != nil || len(r.Data) != 65536) ||
			extra == 1 && (!errors.Is(err, ErrResponse) || len(r.Data) != 0) {
			t.Errorf("extra=%d calls=%d size=%d err=%v", extra, calls, len(r.Data), err)
		}
	}
}

func TestContinuationStatus(t *testing.T) {
	for _, sw := range []apdu.StatusWord{0x6200, 0x63c1, 0x9000, 0x9110, 0x9200, 0x9f01} {
		tx := transmit(func(apdu.Command) (apdu.Response, error) {
			return apdu.Response{SW: sw}, nil
		})
		if r, err := collect(t.Context(), tx, 0, apdu.Response{SW: 0x6110}); err != nil || r.SW != sw {
			t.Fatalf("status %v: %+v %v", sw, r, err)
		}
	}
}

func TestCancelBeforeGetResponse(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	tx := transmit(func(c apdu.Command) (apdu.Response, error) {
		if c.INS == 0xc0 {
			t.Fatal("sent GET RESPONSE after cancellation")
		}
		cancel()
		return apdu.Response{SW: 0x6110}, nil
	})
	if _, err := Send(ctx, tx, apdu.Command{INS: 0xca, Le: 256}, 0, 0); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}
