package keyset

import (
	"bytes"
	"errors"
	"fmt"
	"testing"

	"github.com/gomaja-labs/go-gp-card/internal/testutil"
)

func makeKey(t *testing.T, id byte, kind KeyType, n int) Key {
	t.Helper()
	k, err := NewKey(id, kind, testutil.Sequence(n))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestKeyCheckAndZero(t *testing.T) {
	for _, tc := range []struct {
		kind KeyType
		n    int
		want KCV
	}{
		{AES, 16, KCV{0xc3, 0x52, 0x80}}, {AES, 24, KCV{0x38, 0xfc, 0xb6}}, {AES, 32, KCV{0x75, 0xe2, 0x08}},
		{DES, 16, KCV{0xdd, 0xad, 0xa1}}, {DES, 24, KCV{0x89, 0x4b, 0xc3}}, {PSKTLS, 16, KCV{0x56, 0x17, 0x8b}},
	} {
		raw := testutil.Sequence(tc.n)
		key, err := NewKey(1, tc.kind, raw)
		if err != nil {
			t.Fatal(err)
		}
		clear(raw)
		got, err := key.KCV()
		if got != tc.want || err != nil {
			t.Errorf("%02x/%d KCV %x: %v", tc.kind, tc.n, got, err)
		}
		exposed := key.Bytes()
		clear(exposed)
		if !bytes.Equal(key.Bytes(), testutil.Sequence(tc.n)) {
			t.Fatal("material alias")
		}
		ks := KeySet{Version: 1, Keys: []Key{key}}
		for _, v := range []any{key, ks, DEK{Key: key, Version: 1}} {
			if s := fmt.Sprintf("%v %+v %#v", v, v, v); s != "[REDACTED] [REDACTED] [REDACTED]" {
				t.Fatal("key printed")
			}
		}
		secret := key.material.value
		ks.Zero()
		if key.Len() != 0 || ks.Keys != nil || !bytes.Equal(secret, make([]byte, tc.n)) {
			t.Fatal("uncleared material")
		}
		if _, err := key.KCV(); err == nil {
			t.Fatal("usable after zero")
		}
		key.Zero()
	}
}
func TestInvalidKey(t *testing.T) {
	for _, c := range []struct {
		id  byte
		typ KeyType
		n   int
	}{{128, AES, 16}, {1, AES, 0}, {1, AES, 15}, {1, AES, 17}, {1, DES, 8}, {1, DES, 32}, {1, PSKTLS, 0}, {1, PSKTLS, 65536}, {1, 0x91, 16}} {
		if _, err := NewKey(c.id, c.typ, make([]byte, c.n)); !errors.Is(err, ErrInvalidKey) {
			t.Fatal(c, err)
		}
	}
	if _, err := AESKCV(nil); err == nil {
		t.Fatal("zero AES")
	}
	if _, err := DESKCV(nil); err == nil {
		t.Fatal("zero DES")
	}
	var k Key
	k.Zero()
	if k.Bytes() != nil || k.Len() != 0 {
		t.Fatal("zero key")
	}
}

func TestWrap(t *testing.T) {
	for _, c := range []struct {
		kind KeyType
		n    int
		mode WrapMode
		want string
	}{
		{AES, 16, Remote, "0a940bb5416ef045f1c39458c653ea5a"},
		{AES, 32, Remote, "5a6e045708fb7196f02e553d02c3a692c77147ebd5121de8d0fae7762423b6bf"},
		{DES, 16, Remote, "df0b6c9c31cd0ce415ed56d7c7145386"},
		{DES, 24, LegacySession, "58ed248f77f6b19e8c45c6184f56886365abd6ae1ad58520"},
		{DES, 16, TLSKeySet, "df0b6c9c31cd0ce4eeb30a81671a4f49"},
	} {
		id := byte(3)
		if c.mode == TLSKeySet {
			id = 2
		}
		dek := DEK{Version: 1, Key: makeKey(t, id, c.kind, c.n), Mode: c.mode}
		if c.mode == TLSKeySet {
			dek.PSKID = 1
		}
		k := makeKey(t, 1, c.kind, c.n)
		out, err := dek.Wrap(k)
		if err != nil || !bytes.Equal(out, testutil.Hex(c.want)) {
			t.Fatalf("wrap %x: %v", out, err)
		}
		check, err := k.KCV()
		if err != nil {
			t.Fatal(err)
		}
		got, err := dek.Unwrap(k.ID(), c.kind, c.n, out, check)
		if err != nil || !bytes.Equal(got.Bytes(), k.Bytes()) {
			t.Fatal(err)
		}
		out[0] ^= 1
		if _, err = dek.Unwrap(1, c.kind, c.n, out, check); !errors.Is(err, ErrCheckValue) {
			t.Errorf("tamper %v", err)
		}
		if _, err = dek.Unwrap(1, c.kind, c.n, out[1:], check); err == nil {
			t.Error("short")
		}
	}
}
func TestWrapGuards(t *testing.T) {
	for _, c := range []struct {
		dt, kt KeyType
		dn, kn int
	}{
		{DES, AES, 24, 16}, {AES, AES, 16, 32}, {AES, AES, 16, 24}, {AES, AES, 24, 32}, {DES, DES, 16, 24}, {PSKTLS, DES, 16, 16},
	} {
		dek := DEK{Version: 1, Key: makeKey(t, 3, c.dt, c.dn)}
		k := makeKey(t, 1, c.kt, c.kn)
		_, err := dek.Wrap(k)
		var ve *ValidationError
		if !errors.As(err, &ve) || !errors.Is(err, ErrDEK) {
			t.Fatal(c, err)
		}
		if _, err = dek.Unwrap(1, c.kt, c.kn, make([]byte, 32), KCV{}); !errors.Is(err, ErrDEK) {
			t.Fatal(err)
		}
	}
}

// GPCS v2.3.1 §11.8.2.3.4 and TS 102 226 V19.0.0 §8.2.1.5.1 have
// different scopes. Only local AES migration can relax the recommendation.
func TestLocalMigration(t *testing.T) {
	for _, tc := range []struct {
		mode WrapMode
		dek  KeyType
		want string
	}{
		{LegacySession, DES, "df0b6c9c31cd0ce415ed56d7c7145386970bb3c1a7b10ae644e5df2980700a3b"},
		{AESChannel, AES, "0a940bb5416ef045f1c39458c653ea5a3cf456b4ca488aa383c79c98b34797cb"},
	} {
		d := DEK{Mode: tc.mode, Version: 0xff, Key: makeKey(t, 3, tc.dek, 16)}
		k := makeKey(t, 1, AES, 32)
		check, err := k.KCV()
		if err != nil {
			t.Fatal(err)
		}
		want := testutil.Hex(tc.want)
		for _, optIn := range []bool{false, true, false} {
			d.AllowLegacyMigration = optIn
			enc, wrapErr := d.Wrap(k)
			back, unwrapErr := d.Unwrap(1, AES, 32, want, check)
			if !optIn {
				if !errors.Is(wrapErr, ErrDEK) || !errors.Is(unwrapErr, ErrDEK) || enc != nil || back.Len() != 0 {
					t.Fatalf("mode %d allowed migration by default", tc.mode)
				}
				continue
			}
			if wrapErr != nil || !bytes.Equal(enc, want) || unwrapErr != nil || !bytes.Equal(back.Bytes(), k.Bytes()) {
				t.Fatalf("mode %d migration: wrap %v, unwrap %v", tc.mode, wrapErr, unwrapErr)
			}
			back.Zero()
			check[0] ^= 1
			if got, err := d.Unwrap(1, AES, 32, want, check); !errors.Is(err, ErrCheckValue) || got.Len() != 0 {
				t.Fatal("migration skipped KCV verification", err)
			}
			check[0] ^= 1
		}
		d.Zero()
		k.Zero()
	}
}

func TestMigrationScope(t *testing.T) {
	for _, tc := range []struct {
		mode WrapMode
		id   byte
		dek  KeyType
		kind KeyType
		size int
	}{
		{Remote, 3, DES, AES, 16},
		{Remote, 3, AES, AES, 32},
		{Remote, 3, AES, AES, 16},
		{TLSKeySet, 3, DES, AES, 16},
		{TLSKeySet, 3, AES, AES, 32},
		{TLSKeySet, 3, AES, AES, 16},
		{LegacySession, 3, DES, DES, 24},
		{LegacySession, 2, DES, AES, 16},
		{LegacySession, 3, AES, AES, 16},
		{AESChannel, 3, DES, AES, 16},
	} {
		d := DEK{Mode: tc.mode, Version: 1, Key: makeKey(t, tc.id, tc.dek, 16), AllowLegacyMigration: true}
		if tc.mode == TLSKeySet {
			d.PSKID = 2
		}
		k := makeKey(t, 1, tc.kind, tc.size)
		if enc, err := d.Wrap(k); !errors.Is(err, ErrDEK) || enc != nil {
			t.Errorf("%+v: unexpected migration wrap, err=%v", tc, err)
		}
		if back, err := d.Unwrap(1, tc.kind, tc.size, make([]byte, tc.size), KCV{}); !errors.Is(err, ErrDEK) || back.Len() != 0 {
			t.Errorf("%+v: unexpected migration unwrap, err=%v", tc, err)
		}
		d.Zero()
		k.Zero()
	}
}

func FuzzWrap(f *testing.F) {
	f.Add(byte(AES), byte(24), testutil.Sequence(24))
	f.Add(byte(DES), byte(16), testutil.Sequence(16))
	f.Add(byte(PSKTLS), byte(32), testutil.Sequence(17))
	f.Fuzz(func(t *testing.T, typ, n byte, b []byte) {
		if len(b) > 4096 {
			return
		}
		k, err := NewKey(1, KeyType(typ), b)
		if err != nil {
			return
		}
		dek := DEK{Version: 1, Key: makeKey(t, 3, AES, []int{16, 24, 32}[n%3])}
		enc, err := dek.Wrap(k)
		if k.Type() == AES && k.Len() > dek.Key.Len() {
			if !errors.Is(err, ErrDEK) {
				t.Fatal(err)
			}
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		check, err := k.KCV()
		if err != nil {
			t.Fatal(err)
		}
		back, err := dek.Unwrap(1, k.Type(), len(b), enc, check)
		if err != nil || !bytes.Equal(b, back.Bytes()) {
			t.Fatal("round trip", err)
		}
	})
}

func TestZeroNilSet(t *testing.T) {
	var ks *KeySet
	ks.Zero()
}

func TestFactorySessionDEK(t *testing.T) {
	for _, mode := range []WrapMode{AESChannel, LegacySession, Remote, TLSKeySet} {
		kind := AES
		if mode == LegacySession {
			kind = DES
		}
		d := DEK{Mode: mode, Key: makeKey(t, 3, kind, 16)}
		if mode == TLSKeySet {
			d.PSKID = 2
		}
		k := makeKey(t, 1, kind, 16)
		check, err := k.KCV()
		if err != nil {
			t.Fatal(err)
		}
		for _, kvn := range []KeyVersionNumber{0, 1, 0x7f, 0x80, 0xfe, 0xff} {
			d.Version = kvn
			enc, err := d.Wrap(k)
			if kvn == 0 || kvn > 0x7f && (mode == Remote || mode == TLSKeySet) {
				if !errors.Is(err, ErrDEK) || len(enc) != 0 {
					t.Errorf("mode %d accepted KVN %02x", mode, kvn)
				}
				continue
			}
			if err != nil {
				t.Errorf("mode %d KVN %02x: %v", mode, kvn, err)
				continue
			}
			got, err := d.Unwrap(1, kind, 16, enc, check)
			if err != nil || !bytes.Equal(got.Bytes(), k.Bytes()) {
				t.Fatal(mode, kvn, err)
			}
			got.Zero()
		}
		d.Zero()
		k.Zero()
	}
}

func TestIdentifierBoundary(t *testing.T) {
	for _, id := range []byte{0, 1, 0x7f} {
		k := makeKey(t, id, AES, 16)
		if k.ID() != id {
			t.Fatal("changed identifier")
		}
		k.Zero()
	}
	_, err := NewKey(0x80, AES, testutil.Sequence(16))
	var validation *ValidationError
	if !errors.As(err, &validation) || validation.Error() != "keyset: invalid key (identifier, type or length)" {
		t.Fatal(err)
	}
}
