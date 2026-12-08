package oauth2server

import (
	"strings"
	"testing"
)

// TestPKCEGrammar pins RFC 7636 §4.1/§4.2. The S256 transform accepts any
// bytes, so without the grammar check a client that stored S256("") could
// exchange a code with no code_verifier.
func TestPKCEGrammar(t *testing.T) {
	for _, v := range []string{"", "short", strings.Repeat("a", 42), strings.Repeat("a", 129), "has space", "has+plus"} {
		if validPKCEVerifier(v) {
			t.Errorf("validPKCEVerifier accepted %q", v)
		}
	}
	good := strings.Repeat("a", 43)
	if !validPKCEVerifier(good) {
		t.Fatal("validPKCEVerifier rejected a 43-character unreserved verifier")
	}
	if !validPKCEVerifier("A-Z.a_z~0-9" + strings.Repeat("x", 32)) {
		t.Fatal("validPKCEVerifier rejected the full unreserved alphabet")
	}
	if validPKCEChallenge("") || validPKCEChallenge(strings.Repeat("a", 42)) {
		t.Fatal("validPKCEChallenge accepted a non-43-character challenge")
	}
	if validPKCEChallenge(good) != true {
		t.Fatal("validPKCEChallenge rejected a 43-character base64url challenge")
	}
}

// TestNormalizeUserCode pins the human spelling tolerance: lowercase and a
// missing dash must still find the code (and not waste an anti-guessing
// attempt on a correct entry).
func TestNormalizeUserCode(t *testing.T) {
	cases := map[string]string{
		"ABCD-EFGH":   "ABCD-EFGH",
		"abcd-efgh":   "ABCD-EFGH",
		"abcdefgh":    "ABCD-EFGH",
		" abcd efgh ": "ABCD-EFGH",
	}
	for in, want := range cases {
		if got := normalizeUserCode(in); got != want {
			t.Errorf("normalizeUserCode(%q) = %q, want %q", in, got, want)
		}
	}
}
