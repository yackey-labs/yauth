package mfa

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"io"
	"testing"
)

// TestCiphertextBoundToPurpose pins the AAD binding: a blob sealed for this
// plugin must not open under another purpose's AAD, while a legacy AAD-less
// blob still decrypts (so existing rows survive the change).
func TestCiphertextBoundToPurpose(t *testing.T) {
	var key [32]byte
	if _, err := io.ReadFull(rand.Reader, key[:]); err != nil {
		t.Fatal(err)
	}
	blob, err := encryptSecret(key, "my-totp-seed")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := base64.StdEncoding.DecodeString(blob)
	block, _ := aes.NewCipher(key[:])
	gcm, _ := cipher.NewGCM(block)
	ns := gcm.NonceSize()
	if _, err := gcm.Open(nil, raw[:ns], raw[ns:], []byte("yauth/oauth/token/v1")); err == nil {
		t.Fatal("a blob sealed by mfa opened under the oauth AAD")
	}
	if pt, err := decryptSecret(key, blob); err != nil || pt != "my-totp-seed" {
		t.Fatalf("own blob did not decrypt: %q %v", pt, err)
	}

	// A pre-AAD row (nil associated data) must remain readable.
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		t.Fatal(err)
	}
	legacy := append(append([]byte(nil), nonce...), gcm.Seal(nil, nonce, []byte("legacy-seed"), nil)...)
	if pt, err := decryptSecret(key, base64.StdEncoding.EncodeToString(legacy)); err != nil || pt != "legacy-seed" {
		t.Fatalf("legacy AAD-less blob did not decrypt: %q %v", pt, err)
	}
}
