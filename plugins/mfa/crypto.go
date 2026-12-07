package mfa

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
)

// cryptoAAD binds a ciphertext to this plugin's purpose. The old envelope
// had no associated data, so a blob from another plugin (or another row)
// decrypted here when two plugins shared a key. Legacy AAD-less blobs remain
// readable via the fallback in decryptSecret.
const cryptoAAD = "yauth/mfa/secret/v1"

// encryptSecret AES-256-GCM-encrypts plaintext with key. The output is the
// base64-encoded concatenation of nonce || ciphertext, where ciphertext is
// the GCM seal output (which already includes the authentication tag).
func encryptSecret(key [32]byte, plaintext string) (string, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return "", fmt.Errorf("mfa: aes new cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("mfa: new gcm: %w", err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", fmt.Errorf("mfa: read nonce: %w", err)
	}
	ct := gcm.Seal(nil, nonce, []byte(plaintext), []byte(cryptoAAD))
	out := make([]byte, 0, len(nonce)+len(ct))
	out = append(out, nonce...)
	out = append(out, ct...)
	return base64.StdEncoding.EncodeToString(out), nil
}

// decryptSecret reverses encryptSecret. Returns an error if the input is
// not a valid base64 encoding, is too short to contain a nonce, or fails
// authentication.
func decryptSecret(key [32]byte, b64 string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return "", fmt.Errorf("mfa: base64 decode: %w", err)
	}
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return "", fmt.Errorf("mfa: aes new cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("mfa: new gcm: %w", err)
	}
	ns := gcm.NonceSize()
	if len(raw) < ns {
		return "", errors.New("mfa: ciphertext too short")
	}
	nonce, ct := raw[:ns], raw[ns:]
	pt, err := gcm.Open(nil, nonce, ct, []byte(cryptoAAD))
	if err != nil {
		// Rows written before purpose binding have no AAD. Keep them
		// readable; the next re-encryption moves them to the bound form.
		pt, err = gcm.Open(nil, nonce, ct, nil)
	}
	if err != nil {
		return "", fmt.Errorf("mfa: gcm open: %w", err)
	}
	return string(pt), nil
}
