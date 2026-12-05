package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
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
//
//	key = PBKDF2(password, salt=password, iterations=10000, keyLen=16, hash=SHA-256)
//
// Legacy v1 encryption:
//
//	iv  = 12 random bytes (sent in the `x-salt` header, base64)
//	out = AES-128-GCM(key, iv).Seal(plaintext)   // ciphertext || tag
//	wire= base64(out)
//
// In v2, each encrypted value uses a fresh nonce and carries it in
// base64(nonce || ciphertext || tag).
type Cipher struct {
	aead cipher.AEAD
}

const (
	IVLength             = 12
	MinV2CiphertextBytes = IVLength + 16
	KeyLengthBits        = 128
	KeyLengthBytes       = KeyLengthBits / 8
	pbkdf2Iter           = 10000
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
	raw, err := decodeBase64(b64Ciphertext)
	if err != nil {
		return nil, err
	}
	return c.aead.Open(nil, iv, raw, nil)
}

// EncryptV2 encrypts plaintext with a fresh random nonce.
func (c *Cipher) EncryptV2(plaintext []byte) (string, error) {
	nonce := make([]byte, IVLength)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return c.EncryptV2WithNonce(plaintext, nonce)
}

// EncryptV2WithNonce returns base64(nonce || ciphertext || tag).
// The caller must supply a nonce that has never been used with this key.
func (c *Cipher) EncryptV2WithNonce(plaintext, nonce []byte) (string, error) {
	if len(nonce) != IVLength {
		return "", errors.New("crypto: nonce must be 12 bytes")
	}
	ctTag := c.aead.Seal(nil, nonce, plaintext, nil)
	raw := make([]byte, IVLength, IVLength+len(ctTag))
	copy(raw, nonce)
	return base64.StdEncoding.EncodeToString(append(raw, ctTag...)), nil
}

// DecryptV2 authenticates and decrypts base64(nonce || ciphertext || tag).
func (c *Cipher) DecryptV2(b64Ciphertext string) ([]byte, error) {
	raw, err := decodeBase64(b64Ciphertext)
	if err != nil {
		return nil, err
	}
	if len(raw) < IVLength+c.aead.Overhead() {
		return nil, errors.New("crypto: v2 ciphertext is too short")
	}
	nonce := raw[:IVLength]
	ctTag := raw[IVLength:]
	return c.aead.Open(nil, nonce, ctTag, nil)
}

func decodeBase64(b64 string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return base64.URLEncoding.DecodeString(b64)
	}
	return raw, nil
}

// DecodeIV decodes a base64 iv as sent by the client in the `x-salt` header.
// Standard or URL-safe encodings are both accepted.
func DecodeIV(b64 string) ([]byte, error) {
	iv, err := decodeBase64(b64)
	if err != nil {
		return nil, err
	}
	if len(iv) != IVLength {
		return nil, errors.New("crypto: iv length must be 12 bytes")
	}
	return iv, nil
}
