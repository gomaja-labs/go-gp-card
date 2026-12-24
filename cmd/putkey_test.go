package cmd

import (
	"bytes"
	"errors"
	"testing"

	"github.com/gomaja-labs/go-gp-card/internal/testutil"
	"github.com/gomaja-labs/go-gp-card/keyset"
	"github.com/gomaja-labs/go-uicc/apdu"
)

func testKey(t *testing.T, id byte, kind keyset.KeyType, n int) keyset.Key {
	t.Helper()
	k, err := keyset.NewKey(id, kind, testutil.Sequence(n))
	if err != nil {
		t.Fatal(err)
	}
	return k
}
func keyRequest(t *testing.T, kind keyset.KeyType, n int) PutKeyRequest {
	t.Helper()
	return PutKeyRequest{Keys: keyset.KeySet{Version: 2, Keys: []keyset.Key{testKey(t, 1, kind, n)}}, CommandVersion: 1, DEK: keyset.DEK{Version: 1, Key: testKey(t, 3, keyset.AES, 16)}}
}

func TestPutKeyThreeAES(t *testing.T) {
	for _, tc := range []struct{ size, length int }{{16, 71}, {24, 119}, {32, 119}} {
		r := keyRequest(t, keyset.AES, tc.size)
		r.Keys.Keys = append(r.Keys.Keys, testKey(t, 2, keyset.AES, tc.size), testKey(t, 3, keyset.AES, tc.size))
		r.DEK.Key = r.Keys.Keys[2]
		r.MACLength = 8
		c, err := PutKey(r)
		if err != nil || len(c.Data) != tc.length || c.P1 != 0 || c.P2 != 0x81 || c.Data[0] != 2 {
			t.Fatalf("%d: %+v %v", tc.size, c, err)
		}
		data := c.Data[1:]
		for i, key := range r.Keys.Keys {
			encLen := (tc.size + 15) / 16 * 16
			n := encLen + 1
			if i == 1 {
				n++
				if data[n+1] != 8 {
					t.Fatal("MAC length")
				}
			}
			if data[0] != 0x88 || int(data[1]) != n || int(data[2]) != tc.size || data[n+2] != 3 {
				t.Fatalf("key %d: %x", i, data)
			}
			back, err := r.DEK.Unwrap(key.ID(), key.Type(), tc.size, data[3:3+encLen], keyset.KCV(data[n+3:n+6]))
			if err != nil || !bytes.Equal(back.Bytes(), key.Bytes()) {
				t.Fatal(i, err)
			}
			data = data[n+6:]
		}
		if tc.size == 16 {
			checkWire(t, c, "80d8008147028811100a940bb5416ef045f1c39458c653ea5a03c352808812100a940bb5416ef045f1c39458c653ea5a0803c352808811100a940bb5416ef045f1c39458c653ea5a03c3528000")
		}
	}
}
func checkWire(t *testing.T, c apdu.Command, want string) {
	t.Helper()
	raw, err := c.MarshalBinary()
	if err != nil || !bytes.Equal(raw, testutil.Hex(want)) {
		t.Fatalf("got %x (%v), want %s", raw, err, want)
	}
}

func TestPutKeyForms(t *testing.T) {
	psk := keyRequest(t, keyset.PSKTLS, 16)
	psk.Keys.Version = 0x40
	c, err := PutKey(psk)
	if err != nil {
		t.Fatal(err)
	}
	checkWire(t, c, "80d8000118408511100a940bb5416ef045f1c39458c653ea5a0356178b00")
	legacy := keyRequest(t, keyset.DES, 16)
	legacy.Replace = 1
	legacy.DEK.Key = testKey(t, 3, keyset.DES, 16)
	c, err = PutKey(legacy)
	if err != nil {
		t.Fatal(err)
	}
	checkWire(t, c, "80d8010117028010df0b6c9c31cd0ce415ed56d7c714538603ddada100")
	for _, v := range []keyset.KeyVersionNumber{1, 15, 0x11, 0x10, 0x12, 0x30} {
		r := keyRequest(t, keyset.AES, 16)
		r.Keys.Version = v
		r.Keys.Keys[0] = testKey(t, 2, keyset.AES, 16)
		required := v == 1 || v == 15 || v == 0x11
		for _, l := range []byte{0, 3, 4, 8, 16} {
			r.MACLength = l
			_, err = PutKey(r)
			if ok := required && (l == 4 || l == 8) || !required && l == 0; ok != (err == nil) {
				t.Errorf("v=%x MAC=%d: %v", v, l, err)
			}
		}
	}
}

// GPCS v2.3.1 §11.3.3.1.1. Only a basic zero-length component has
// the special meaning "at least 256 bytes".
func TestPSKReplacementInventory(t *testing.T) {
	basic, err := keyset.ParseKeyInfo(testutil.Hex("e00cc00401408500c00403408810"))
	if err != nil {
		t.Fatal(err)
	}
	extended, err := keyset.ParseKeyInfo(testutil.Hex("e00ac0080140ff8501000000"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		size  int
		info  keyset.KeyInfo
		valid bool
	}{
		{"basic 255", 255, basic[0], false},
		{"basic 256", 256, basic[0], true},
		{"basic 257", 257, basic[0], true},
		{"extended exact", 256, extended[0], true},
		{"extended mismatch", 257, extended[0], false},
		{"extended zero", 256, keyset.KeyInfo{ID: 1, Version: 0x40, Extended: true, Components: basic[0].Components}, false},
		{"no components", 256, keyset.KeyInfo{ID: 1, Version: 0x40}, false},
		{"multiple components", 256, keyset.KeyInfo{ID: 1, Version: 0x40, Components: []keyset.Component{
			{Type: keyset.PSKTLS}, {Type: keyset.AES, Length: 16},
		}}, false},
		{"wrong type", 256, keyset.KeyInfo{ID: 1, Version: 0x40, Components: []keyset.Component{{Type: keyset.AES}}}, false},
		{"basic exact mismatch", 256, keyset.KeyInfo{ID: 1, Version: 0x40, Components: []keyset.Component{{Type: keyset.PSKTLS, Length: 255}}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := keyRequest(t, keyset.PSKTLS, tc.size)
			defer r.Keys.Zero()
			defer r.DEK.Zero()
			r.DEK.Version, r.Keys.Version, r.Replace = 0x40, 0x40, 0x40
			r.Inventory = []keyset.KeyInfo{tc.info, basic[1]}
			r.AllowChaining = true
			c, err := PutKey(r)
			if !tc.valid {
				if !errors.Is(err, keyset.ErrInvalidKey) || len(c.Data) != 0 {
					t.Fatal("inventory mismatch accepted", err)
				}
				return
			}
			if err != nil || c.P1 != 0x40 || c.P2 != 1 || len(c.Data) <= 255 {
				t.Fatalf("logical PUT KEY: P1=%x P2=%x length=%d err=%v", c.P1, c.P2, len(c.Data), err)
			}
			// Only Transmit owns P1 bit 8. The final fragment restores
			// the original replacement version (GPCS §11.1.5.1).
			var data []byte
			tx := transmitter(func(part apdu.Command) (apdu.Response, error) {
				data = append(data, part.Data...)
				want := byte(0xc0)
				if len(data) == len(c.Data) {
					want = 0x40
				}
				if part.INS != 0xd8 || part.P1 != want || part.P2 != 1 || len(part.Data) > 128 {
					t.Fatal("incorrect PUT KEY fragment")
				}
				return apdu.Response{SW: 0x9000}, nil
			})
			if _, err := Transmit(t.Context(), tx, c, 128); err != nil || !bytes.Equal(data, c.Data) {
				t.Fatal("chained PUT KEY", err)
			}
		})
	}
}

func TestFactorySessionPutKey(t *testing.T) {
	r := keyRequest(t, keyset.AES, 16)
	defer r.Keys.Zero()
	defer r.DEK.Zero()
	r.CommandVersion = 0
	r.DEK.Mode = keyset.AESChannel
	r.DEK.Version = 0xff
	for _, v := range []keyset.KeyVersionNumber{0, 1, 0x7f, 0x80, 0xff} {
		r.Keys.Version = v
		c, err := PutKey(r)
		if v == 1 || v == 0x7f {
			if err != nil || c.P1 != 0 || len(c.Data) == 0 || c.Data[0] != byte(v) {
				t.Errorf("cannot provision %x: %v", v, err)
			}
		} else if !errors.Is(err, keyset.ErrInvalidKey) || len(c.Data) > 0 {
			t.Errorf("accepted target %x", v)
		}
	}
	r.Keys.Version = 1
	r.Replace = 0xff
	if c, err := PutKey(r); !errors.Is(err, keyset.ErrInvalidKey) || len(c.Data) > 0 {
		t.Fatal("factory replacement version accepted", err)
	}
}

func TestPutKeyPolicy(t *testing.T) {
	for _, change := range []func(*PutKeyRequest){
		func(r *PutKeyRequest) { r.DEK.Key = testKey(t, 3, keyset.DES, 24) },
		func(r *PutKeyRequest) { r.Keys.Keys[0] = testKey(t, 1, keyset.AES, 32) },
		func(r *PutKeyRequest) { r.DEK.Key = testKey(t, 2, keyset.AES, 16) },
		func(r *PutKeyRequest) { r.DEK.Version = 2 },
		func(r *PutKeyRequest) { r.Replace = 2 },
		func(r *PutKeyRequest) { r.AddToExisting = true },
		func(r *PutKeyRequest) { r.Replace = 0x80 },
		func(r *PutKeyRequest) { r.Keys.Version = 0 },
		func(r *PutKeyRequest) { r.Keys.Keys = nil },
		func(r *PutKeyRequest) { r.Keys.Keys = append(r.Keys.Keys, testKey(t, 3, keyset.AES, 16)) },
		func(r *PutKeyRequest) { r.MACLength = 8 },
		func(r *PutKeyRequest) { r.Keys.Keys[0] = testKey(t, 1, keyset.PSKTLS, 245) },
	} {
		r := keyRequest(t, keyset.AES, 16)
		change(&r)
		var ve *keyset.ValidationError
		if c, err := PutKey(r); !errors.As(err, &ve) || len(c.Data) != 0 {
			t.Errorf("%+v %v", c, err)
		}
	}
	r := keyRequest(t, keyset.AES, 16)
	r.AddToExisting = true
	r.DEK.Version = 2
	if _, err := PutKey(r); err != nil {
		t.Fatal(err)
	}
	r.AddToExisting = false
	r.DEK.Version = 1
	r.Replace = 2
	r.Standalone = true
	if _, err := PutKey(r); err != nil {
		t.Fatal(err)
	}
}

func TestPutKeyResponse(t *testing.T) {
	r := keyRequest(t, keyset.AES, 16)
	for _, s := range []string{"", "02", "02c352", "02c3528000", "00c35280"} {
		if _, err := ParsePutKeyResponse(testutil.Hex(s)); err == nil {
			t.Fatal(s)
		}
	}
	for _, s := range []string{"02c35280", "03c35280", "02c35280c35280", "02c35281"} {
		p, err := ParsePutKeyResponse(testutil.Hex(s))
		if err != nil {
			t.Fatal(err)
		}
		if (p.Verify(r.Keys) == nil) != (s == "02c35280") {
			t.Fatal(s)
		}
	}
}

// TS 102 226 §§8.2.1.5.0–1. The packet uses version 01, the old set
// is 02 and its replacement is 03. The synthetic AES-256 keys differ
// so that reordering, reusing a CBC IV or wrapping with the new DEK
// changes the independently computed command.
func TestPutKeyRenumberAndVerify(t *testing.T) {
	inventory, err := keyset.ParseKeyInfo(testutil.Hex("e024" +
		"c00403028820c00402028820c00401028820" +
		"c00403018820c00402018820c00401018820"))
	if err != nil {
		t.Fatal(err)
	}
	material := testutil.Sequence(128)
	defer clear(material)
	r := PutKeyRequest{
		CommandVersion: 1, Replace: 2, MACLength: 8, Inventory: inventory,
		DEK:  keyset.DEK{Version: 2, Key: testKey(t, 3, keyset.AES, 32)},
		Keys: keyset.KeySet{Version: 3},
	}
	defer r.DEK.Zero()
	defer r.Keys.Zero()
	for id := 1; id <= 3; id++ {
		k, err := keyset.NewKey(byte(id), keyset.AES, material[32*id:32*(id+1)])
		if err != nil {
			t.Fatal(err)
		}
		r.Keys.Keys = append(r.Keys.Keys, k)
	}
	wire(t, "80d802817703"+
		"88212061a6936e4e8f101c1cc1f993b542a0d40f6eac919d8c733bee8593bf182cf16c03d0d72a"+
		"882220a37edf3f975abaef937b62c78d5bb157a36e5f05ba7cce858453a779401a16dd0803ecdcd8"+
		"882120d0a200fef46924a4b82dfff8538ec1b602f7d4742334685208b6fede2b8d2e4703acada300")(PutKey(r))
	response, err := ParsePutKeyResponse(testutil.Hex("03d0d72aecdcd8acada3"))
	if err != nil {
		t.Fatal(err)
	}
	if err := response.Verify(r.Keys); err != nil {
		t.Fatal(err)
	}
	response.Checks[1], response.Checks[2] = response.Checks[2], response.Checks[1]
	if !errors.Is(response.Verify(r.Keys), keyset.ErrCheckValue) {
		t.Fatal("accepted reordered KCVs")
	}
	for _, v := range []keyset.KeyVersionNumber{1, 3} {
		r.DEK.Version = v
		if c, err := PutKey(r); !errors.Is(err, keyset.ErrDEK) || len(c.Data) != 0 {
			t.Fatal("accepted incorrect wrapping key version", v, err)
		}
	}
}

func TestPutKeyDEKContext(t *testing.T) {
	r := keyRequest(t, keyset.AES, 16)
	reject := func() {
		t.Helper()
		var v *keyset.ValidationError
		if c, err := PutKey(r); !errors.Is(err, keyset.ErrDEK) || !errors.As(err, &v) || len(c.Data) > 0 {
			t.Fatal("DEK mismatch produced a command or wrong error", err)
		}
	}
	r.DEK.Key = testKey(t, 3, keyset.DES, 16)
	reject()
	r.DEK.Key = testKey(t, 3, keyset.AES, 16)
	r.Keys.Keys[0] = testKey(t, 1, keyset.AES, 32)
	reject()
	r = keyRequest(t, keyset.AES, 16)
	r.DEK.Mode = keyset.TLSKeySet
	r.DEK.PSKID = 1
	reject()
	r.DEK.Key = testKey(t, 2, keyset.AES, 16)
	if _, err := PutKey(r); err != nil {
		t.Fatal(err)
	}
	r.DEK.PSKID = 0x81
	reject()
	r = keyRequest(t, keyset.AES, 16)
	r.DEK.Mode = keyset.AESChannel
	reject()
	r.CommandVersion = 0
	if _, err := PutKey(r); err != nil {
		t.Fatal(err)
	}
	r.DEK.PSKID = 1
	reject()
}

// Exercise aligned, padded, long-form and chained fields. Compare the
// resulting ciphertext length and KCV position with the selected algorithm.
func FuzzPutKey(f *testing.F) {
	for _, kind := range []keyset.KeyType{keyset.AES, keyset.DES, keyset.PSKTLS} {
		for _, n := range []int{16, 24, 32, 127, 128, 255, 256} {
			f.Add(byte(kind), byte(1), uint8(2), testutil.Sequence(n))
		}
	}
	f.Fuzz(func(t *testing.T, typ, dekIndex, id byte, raw []byte) {
		if len(raw) > 1024 {
			return
		}
		kind := keyset.KeyType(typ)
		target, err := keyset.NewKey(id, kind, raw)
		if err != nil {
			return
		}
		defer target.Zero()
		alg := keyset.AES
		n := 16 + 8*int(dekIndex%3)
		block := 16
		if dekIndex&4 != 0 {
			alg = keyset.DES
			n = min(n, 24)
			block = 8
		}
		dek := keyset.DEK{Version: 1, Key: testKey(t, 3, alg, n)}
		defer dek.Zero()
		r := PutKeyRequest{CommandVersion: 1, DEK: dek, Keys: keyset.KeySet{Version: 0x11, Keys: []keyset.Key{target}}, AllowChaining: true}
		if id == 2 && kind == keyset.AES {
			r.MACLength = 8
		}
		c, err := PutKey(r)
		if (alg != keyset.AES && kind == keyset.AES) || (alg == kind && n < len(raw)) {
			if !errors.Is(err, keyset.ErrDEK) || len(c.Data) != 0 {
				t.Fatal("transport strength check", err)
			}
			return
		}
		if err != nil || c.P2 != id || c.P1 != 0 || len(c.Data) < 7 || c.Data[0] != 0x11 || c.Data[1] != typ {
			t.Fatal("command header", err)
		}
		field := c.Data[2:]
		readLength := func() int {
			t.Helper()
			k := int(field[0])
			field = field[1:]
			switch k {
			case 0x81:
				k = int(field[0])
				field = field[1:]
				if k < 128 {
					t.Fatal("non-minimal length")
				}
			case 0x82:
				k = int(field[0])*256 + int(field[1])
				field = field[2:]
				if k < 256 {
					t.Fatal("non-minimal length")
				}
			default:
				if k > 127 {
					t.Fatal("invalid length")
				}
			}
			return k
		}
		size := readLength()
		if size+4 != len(field) || field[size] != 3 {
			t.Fatal("key data boundary")
		}
		want, err := target.KCV()
		if err != nil || !bytes.Equal(field[size+1:], want[:]) {
			t.Fatal("check value", err)
		}
		field = field[:size]
		aligned := (len(raw) + block - 1) / block * block
		if kind != keyset.DES || len(raw) != aligned {
			if readLength() != len(raw) {
				t.Fatal("clear key length")
			}
		}
		if r.MACLength > 0 {
			if field[len(field)-1] != 8 {
				t.Fatal("KID MAC length")
			}
			field = field[:len(field)-1]
		}
		if len(field) != aligned {
			t.Fatal("ciphertext length")
		}
		decoded, err := dek.Unwrap(id, kind, len(raw), field, want)
		if err != nil || !bytes.Equal(decoded.Bytes(), raw) {
			t.Fatal("unwrapped data", err)
		}
		decoded.Zero()
	})
}

// A 176-byte PSK occupies 185 bytes with two long-form lengths and
// the next three 16-byte AES keys occupy 69. The KVN makes Lc exactly FF.
func TestPutKeyShortLimit(t *testing.T) {
	r := keyRequest(t, keyset.PSKTLS, 176)
	r.Keys.Version = 0x40
	for id := byte(2); id <= 4; id++ {
		r.Keys.Keys = append(r.Keys.Keys, testKey(t, id, keyset.AES, 16))
	}
	c, err := PutKey(r)
	if err != nil || len(c.Data) != 255 || c.Data[186] != 0x88 || c.P2 != 0x81 {
		t.Fatal(len(c.Data), err)
	}
	raw, err := c.MarshalBinary()
	if err != nil || len(raw) != 261 || raw[4] != 0xff {
		t.Fatal(len(raw), err)
	}
	r.Keys.Keys[0] = testKey(t, 1, keyset.PSKTLS, 177)
	if _, err = PutKey(r); err == nil {
		t.Fatal("oversized short command")
	}
	r.AllowChaining = true
	if c, err = PutKey(r); err != nil || len(c.Data) != 271 {
		t.Fatal(len(c.Data), err)
	}
}

// GPCS §11.8.2 and TS 102 226 §§8.2.1.5.0–1. Vary the widths of
// adjacent AES components, including the optional KID MAC length.
func FuzzKeySetEncoding(f *testing.F) {
	f.Add(byte(0), byte(1), []byte{1, 2, 3})
	f.Add(byte(2), byte(0x11), []byte{0, 1, 2})
	f.Add(byte(1), byte(0x31), []byte{2, 1, 0})
	f.Fuzz(func(t *testing.T, selector, version byte, sizes []byte) {
		if len(sizes) == 0 {
			return
		}
		r := PutKeyRequest{CommandVersion: 1, DEK: keyset.DEK{Version: 1, Key: testKey(t, 3, keyset.AES, 32)}}
		defer r.DEK.Zero()
		defer r.Keys.Zero()
		r.Keys.Version = keyset.KeyVersionNumber(1 + (version-1)%127)
		count := min(3, len(sizes))
		for i, size := range sizes[:count] {
			data := bytes.Repeat([]byte{selector + byte(i)}, 16+8*int(size%3))
			k, err := keyset.NewKey(byte(i+1), keyset.AES, data)
			if err != nil {
				t.Fatal(err)
			}
			r.Keys.Keys = append(r.Keys.Keys, k)
		}
		if count >= 2 && (r.Keys.Version <= 15 || r.Keys.Version == 0x11) {
			r.MACLength = 4 + 4*(selector&1)
		}
		c, err := PutKey(r)
		p2 := byte(1)
		if count > 1 {
			p2 |= 0x80
		}
		if err != nil || c.P2 != p2 || len(c.Data) < 1 || c.Data[0] != byte(r.Keys.Version) {
			t.Fatal("PUT KEY header", err)
		}
		response := []byte{c.Data[0]}
		data := c.Data[1:]
		for _, k := range r.Keys.Keys {
			enc := (k.Len() + 15) / 16 * 16
			size := 1 + enc
			mac := k.ID() == 2 && r.MACLength != 0
			if mac {
				size++
			}
			if len(data) < size+6 || data[0] != 0x88 || int(data[1]) != size || int(data[2]) != k.Len() || mac && data[size+1] != r.MACLength || data[size+2] != 3 {
				t.Fatal("component framing")
			}
			check := keyset.KCV(data[size+3 : size+6])
			back, err := r.DEK.Unwrap(k.ID(), k.Type(), k.Len(), data[3:3+enc], check)
			if err != nil || !bytes.Equal(back.Bytes(), k.Bytes()) {
				t.Fatal("key order", err)
			}
			back.Zero()
			response = append(response, check[:]...)
			data = data[size+6:]
		}
		reply, err := ParsePutKeyResponse(response)
		if len(data) != 0 || err != nil || reply.Verify(r.Keys) != nil {
			t.Fatal("KCV order", err)
		}
	})
}
