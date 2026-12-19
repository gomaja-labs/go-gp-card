package cmac

import (
	"bytes"
	"crypto/aes"
	"testing"

	"github.com/gomaja-labs/go-gp-card/internal/testutil"
)

func TestCMAC(t *testing.T) {
	// NIST, Examples with Intermediate Values, CMAC-AES, #1-4.
	msg := testutil.Hex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51" +
		"30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710")
	for _, tt := range []struct {
		key  string
		tags [4]string
	}{
		{"2b7e151628aed2a6abf7158809cf4f3c", [4]string{"bb1d6929e95937287fa37d129b756746", "070a16b46b4d4144f79bdd9dd04a287c", "7d85449ea6ea19c823a7bf78837dfade", "51f0bebf7e3b9d92fc49741779363cfe"}},
		{"8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b", [4]string{"d17ddf46adaacde531cac483de7a9367", "9e99a7bf31e710900662f65e617c5184", "3d75c194ed96070444a9fa7ec740ecf8", "a1d5df0eed790f794d77589659f39a11"}},
		{"603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4", [4]string{"028962f61b7bf89efc6b551f4667d983", "28a7023f452e8f82bd4bf28d8c37c35c", "156727dc0878944a023c1fe03bad6d93", "e1992190549f6ed5696a2c056c315410"}},
	} {
		key, err := aes.NewCipher(testutil.Hex(tt.key))
		if err != nil {
			t.Fatal(err)
		}
		for i, n := range []int{0, 16, 20, 64} {
			got := Sum(key, msg[:n])
			if !bytes.Equal(got[:], testutil.Hex(tt.tags[i])) {
				t.Fatalf("CMAC for %d bytes = %x", n, got)
			}
		}
	}
}
