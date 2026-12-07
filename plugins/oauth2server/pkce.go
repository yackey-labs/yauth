package oauth2server

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
)

// pkceS256Challenge computes base64url(sha256(verifier)) per RFC 7636
// §4.6. The output uses the URL-safe alphabet without padding to match
// what clients send in code_challenge.
func pkceS256Challenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// pkceVerify reports whether verifier matches the stored challenge under
// the S256 method. Constant-time compare is used to keep the PKCE check
// resistant to timing oracles.
func pkceVerify(verifier, challenge string) bool {
	got := pkceS256Challenge(verifier)
	return subtle.ConstantTimeCompare([]byte(got), []byte(challenge)) == 1
}

// validPKCEVerifier enforces RFC 7636 §4.1: 43–128 characters from the
// unreserved set. The S256 transform itself accepts any bytes, so without
// this a client that registered S256("") can exchange a code with no
// code_verifier at all.
func validPKCEVerifier(v string) bool {
	if len(v) < 43 || len(v) > 128 {
		return false
	}
	for i := 0; i < len(v); i++ {
		if !isUnreserved(v[i]) {
			return false
		}
	}
	return true
}

// validPKCEChallenge enforces the S256 shape: 43 base64url characters.
func validPKCEChallenge(c string) bool {
	if len(c) != 43 {
		return false
	}
	for i := 0; i < len(c); i++ {
		switch b := c[i]; {
		case b >= 'A' && b <= 'Z', b >= 'a' && b <= 'z', b >= '0' && b <= '9', b == '-', b == '_':
		default:
			return false
		}
	}
	return true
}

func isUnreserved(b byte) bool {
	return ('A' <= b && b <= 'Z') || ('a' <= b && b <= 'z') ||
		('0' <= b && b <= '9') || b == '-' || b == '.' || b == '_' || b == '~'
}

// PKCEChallengeForTest exposes pkceS256Challenge to the package test
// suite so tests can produce a matching challenge for a verifier.
func PKCEChallengeForTest(verifier string) string {
	return pkceS256Challenge(verifier)
}
