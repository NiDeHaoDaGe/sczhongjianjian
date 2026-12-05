package crypto

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"golang.org/x/crypto/pbkdf2"
)

func TestRoundTrip(t *testing.T) {
	c, err := NewCipher("super-secret-password-123")
	if err != nil {
		t.Fatal(err)
	}
	iv := make([]byte, IVLength)
	_, _ = rand.Read(iv)

	plaintext := []byte(`{"email":"a@b.com","password":"hunter2","captcha":"12345"}`)
	ct, err := c.Encrypt(plaintext, iv)
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.Decrypt(ct, iv)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(plaintext, got) {
		t.Fatalf("round-trip mismatch:\n  want %q\n  got  %q", plaintext, got)
	}
}

func TestKeyDerivationStable(t *testing.T) {
	c1, _ := NewCipher("p4ssw0rd")
	c2, _ := NewCipher("p4ssw0rd")
	iv := bytes.Repeat([]byte{0xab}, IVLength)
	pt := []byte("ping")
	a, _ := c1.Encrypt(pt, iv)
	b, _ := c2.Encrypt(pt, iv)
	if a != b {
		t.Fatalf("expected stable key+iv → identical ciphertext, got %s vs %s", a, b)
	}
}

func TestWrongKeyFails(t *testing.T) {
	c1, _ := NewCipher("alpha")
	c2, _ := NewCipher("bravo")
	iv := make([]byte, IVLength)
	_, _ = rand.Read(iv)
	ct, _ := c1.Encrypt([]byte("secret"), iv)
	if _, err := c2.Decrypt(ct, iv); err == nil {
		t.Fatal("expected decryption with wrong key to fail")
	}
}

func TestDecodeIV(t *testing.T) {
	cases := []struct {
		name    string
		input   string
		wantErr bool
	}{
		{"std", "AAAAAAAAAAAAAAAA", false}, // 12 bytes of 0
		{"too short", "AAAA", true},
		{"bad b64", "!!!", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := DecodeIV(tc.input)
			if tc.wantErr {
				if err == nil {
					t.Fatal("expected error")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestWireProtocolVectors(t *testing.T) {
	type v2Payload struct {
		Plaintext  string `json:"plaintext"`
		NonceHex   string `json:"nonce_hex"`
		Ciphertext string `json:"ciphertext_b64"`
	}
	var vectors struct {
		Secret     string `json:"secret"`
		DerivedKey string `json:"derived_key_hex"`
		V2Request  struct {
			Query          []v2Payload `json:"query"`
			BodyPlaintext  string      `json:"body_plaintext"`
			BodyNonceHex   string      `json:"body_nonce_hex"`
			BodyCiphertext string      `json:"body_ciphertext_b64"`
		} `json:"v2_request"`
		V2Response v2Payload `json:"v2_response"`
		V1Legacy   struct {
			IVHex              string `json:"iv_hex"`
			Salt               string `json:"x_salt_b64"`
			RequestPlaintext   string `json:"request_body_plaintext"`
			RequestCiphertext  string `json:"request_body_ciphertext_b64"`
			ResponsePlaintext  string `json:"response_plaintext"`
			ResponseCiphertext string `json:"response_ciphertext_b64"`
		} `json:"v1_legacy"`
		Rejected struct {
			Truncated string `json:"truncated_v2_payload_b64"`
			Invalid   string `json:"invalid_base64"`
			Tampered  string `json:"tampered_v2_payload_b64"`
			Legacy    string `json:"v1_payload_as_v2_b64"`
		} `json:"rejected_cases"`
	}

	data, err := os.ReadFile("../httpmw/testdata/wire_protocol_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}

	c, err := NewCipher(vectors.Secret)
	if err != nil {
		t.Fatal(err)
	}
	secret := []byte(vectors.Secret)
	key := pbkdf2.Key(secret, secret, pbkdf2Iter, KeyLengthBytes, sha256.New)
	if got := hex.EncodeToString(key); got != vectors.DerivedKey {
		t.Fatalf("derived key = %s, want %s", got, vectors.DerivedKey)
	}

	req := vectors.V2Request
	for _, payload := range append(req.Query, v2Payload{req.BodyPlaintext, req.BodyNonceHex, req.BodyCiphertext}, vectors.V2Response) {
		t.Run("v2/"+payload.NonceHex, func(t *testing.T) {
			nonce, err := hex.DecodeString(payload.NonceHex)
			if err != nil {
				t.Fatal(err)
			}
			got, err := c.EncryptV2WithNonce([]byte(payload.Plaintext), nonce)
			if err != nil || got != payload.Ciphertext {
				t.Fatalf("EncryptV2WithNonce = %q, %v, want %q", got, err, payload.Ciphertext)
			}
			raw, err := base64.StdEncoding.DecodeString(payload.Ciphertext)
			if err != nil {
				t.Fatal(err)
			}
			for _, encoded := range []string{payload.Ciphertext, base64.URLEncoding.EncodeToString(raw)} {
				plain, err := c.DecryptV2(encoded)
				if err != nil || string(plain) != payload.Plaintext {
					t.Fatalf("DecryptV2(%q) = %q, %v, want %q", encoded, plain, err, payload.Plaintext)
				}
			}
		})
	}

	legacy := vectors.V1Legacy
	iv, err := DecodeIV(legacy.Salt)
	if err != nil || hex.EncodeToString(iv) != legacy.IVHex {
		t.Fatalf("DecodeIV = %x, %v, want %s", iv, err, legacy.IVHex)
	}
	for _, tc := range []struct {
		name       string
		plaintext  string
		ciphertext string
	}{
		{"request", legacy.RequestPlaintext, legacy.RequestCiphertext},
		{"response", legacy.ResponsePlaintext, legacy.ResponseCiphertext},
	} {
		t.Run("v1/"+tc.name, func(t *testing.T) {
			got, err := c.Encrypt([]byte(tc.plaintext), iv)
			if err != nil || got != tc.ciphertext {
				t.Fatalf("Encrypt = %q, %v, want %q", got, err, tc.ciphertext)
			}
			plain, err := c.Decrypt(tc.ciphertext, iv)
			if err != nil || string(plain) != tc.plaintext {
				t.Fatalf("Decrypt = %q, %v, want %q", plain, err, tc.plaintext)
			}
		})
	}

	rejected := vectors.Rejected
	for name, ciphertext := range map[string]string{
		"truncated":      rejected.Truncated,
		"invalid base64": rejected.Invalid,
		"tampered":       rejected.Tampered,
		"legacy v1":      rejected.Legacy,
	} {
		t.Run("rejected/"+name, func(t *testing.T) {
			if _, err := c.DecryptV2(ciphertext); err == nil {
				t.Fatal("DecryptV2 accepted the rejected payload")
			}
		})
	}
}

func TestEncryptV2UsesFreshNonces(t *testing.T) {
	c, err := NewCipher("synthetic-fresh-nonce-test-key")
	if err != nil {
		t.Fatal(err)
	}
	seen := make(map[string]bool)
	for i := 0; i < 5; i++ {
		encrypted, err := c.EncryptV2(nil)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := base64.StdEncoding.DecodeString(encrypted)
		if err != nil || len(raw) != MinV2CiphertextBytes {
			t.Fatalf("decoded empty payload has length %d, error %v, want %d bytes", len(raw), err, MinV2CiphertextBytes)
		}
		nonce := string(raw[:IVLength])
		if seen[nonce] {
			t.Fatalf("reused nonce %x", nonce)
		}
		seen[nonce] = true
		plain, err := c.DecryptV2(encrypted)
		if err != nil || len(plain) != 0 {
			t.Fatalf("DecryptV2 = %q, %v, want empty plaintext", plain, err)
		}
	}
	for _, length := range []int{IVLength - 1, IVLength + 1} {
		if _, err := c.EncryptV2WithNonce(nil, make([]byte, length)); err == nil {
			t.Fatalf("EncryptV2WithNonce accepted a %d-byte nonce", length)
		}
	}
}
