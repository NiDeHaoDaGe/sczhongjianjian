package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/base64"
	"errors"

	"golang.org/x/crypto/pbkdf2"
)

// Cipher implements the same AES-128-GCM scheme used by
// dc8683/v2board-service-security so a JS/Web Crypto client and this
// Go middleware can interoperate.
//
// Key derivation:
//   key = PBKDF2(password, salt=password, iterations=10000, keyLen=16, hash=SHA-256)
//
// Per-message encryption:
//   iv  = 12 random bytes (sent in the `x-salt` header, base64)
//   out = AES-128-GCM(key, iv).Seal(plaintext)   // ciphertext || tag
//   wire= base64(out)
type Cipher struct {
	aead cipher.AEAD
}

const (
	IVLength      = 12
	KeyLengthBits = 128
	KeyLengthBytes = KeyLengthBits / 8
	pbkdf2Iter    = 10000
)

// NewCipher derives a 128-bit AES-GCM key from the password using
// PBKDF2-HMAC-SHA256 with the password itself as the salt and 10000
// iterations (matching the reference TypeScript implementation).
func NewCipher(password string) (*Cipher, error) {
	if password == "" {
		return nil, errors.New("crypto: empty password")
	}
	pwBytes := []byte(password)
	key := pbkdf2.Key(pwBytes, pwBytes, pbkdf2Iter, KeyLengthBytes, sha256.New)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Cipher{aead: aead}, nil
}

// Encrypt encrypts plaintext with the given iv and returns base64(ct || tag).
func (c *Cipher) Encrypt(plaintext, iv []byte) (string, error) {
	if len(iv) != IVLength {
		return "", errors.New("crypto: iv must be 12 bytes")
	}
	out := c.aead.Seal(nil, iv, plaintext, nil)
	return base64.StdEncoding.EncodeToString(out), nil
}

// Decrypt expects base64(ct || tag) and the iv used during encryption.
func (c *Cipher) Decrypt(b64Ciphertext string, iv []byte) ([]byte, error) {
	if len(iv) != IVLength {
		return nil, errors.New("crypto: iv must be 12 bytes")
	}
	raw, err := base64.StdEncoding.DecodeString(b64Ciphertext)
	if err != nil {
		// also try URL-safe encoding for tolerance
		raw, err = base64.URLEncoding.DecodeString(b64Ciphertext)
		if err != nil {
			return nil, err
		}
	}
	return c.aead.Open(nil, iv, raw, nil)
}

// DecodeIV decodes a base64 iv as sent by the client in the `x-salt` header.
// Standard or URL-safe encodings are both accepted.
func DecodeIV(b64 string) ([]byte, error) {
	iv, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		iv, err = base64.URLEncoding.DecodeString(b64)
		if err != nil {
			return nil, err
		}
	}
	if len(iv) != IVLength {
		return nil, errors.New("crypto: iv length must be 12 bytes")
	}
	return iv, nil
}
