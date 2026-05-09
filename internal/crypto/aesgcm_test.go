package crypto

import (
	"bytes"
	"crypto/rand"
	"testing"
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
		{"std", "AAAAAAAAAAAAAAAA", false},                       // 12 bytes of 0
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
