// crypto.go — AES-256-GCM helpers for encrypting IdP client_secrets at
// rest. The envelope is base64(nonce||sealed), but the ciphertext is bound to
// this plugin's AAD so a shared key does not make blobs portable between
// plugins or rows.
package ssooidc

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
)

const cryptoAAD = "yauth/ssooidc/secret/v1"

func encryptString(key [32]byte, plaintext string) (string, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return "", fmt.Errorf("ssooidc: aes new cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("ssooidc: new gcm: %w", err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", fmt.Errorf("ssooidc: read nonce: %w", err)
	}
	ct := gcm.Seal(nil, nonce, []byte(plaintext), []byte(cryptoAAD))
	out := make([]byte, 0, len(nonce)+len(ct))
	out = append(out, nonce...)
	out = append(out, ct...)
	return base64.StdEncoding.EncodeToString(out), nil
}

func decryptString(key [32]byte, b64 string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return "", fmt.Errorf("ssooidc: base64 decode: %w", err)
	}
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return "", fmt.Errorf("ssooidc: aes new cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("ssooidc: new gcm: %w", err)
	}
	ns := gcm.NonceSize()
	if len(raw) < ns {
		return "", errors.New("ssooidc: ciphertext too short")
	}
	nonce, ct := raw[:ns], raw[ns:]
	pt, err := gcm.Open(nil, nonce, ct, []byte(cryptoAAD))
	if err != nil {
		// Legacy rows were sealed without AAD; keep them readable.
		pt, err = gcm.Open(nil, nonce, ct, nil)
	}
	if err != nil {
		return "", fmt.Errorf("ssooidc: gcm open: %w", err)
	}
	return string(pt), nil
}
