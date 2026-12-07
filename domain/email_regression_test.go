package domain

import "testing"

// TestNormalizeEmail_UsesFullCaseFolding pins the identity rule. Simple
// lowercase was wrong in both directions:
//
//   - U+0130 (İ) lowercases to ASCII "i", so two distinct SMTP mailboxes
//     collided and the ASCII address could be squatted;
//   - Σ and ς are case-fold-equal but strings.ToLower maps them to σ and ς,
//     so one identity could end up with two accounts.
func TestNormalizeEmail_UsesFullCaseFolding(t *testing.T) {
	if got, want := NormalizeEmail("Σ@acme.example"), NormalizeEmail("ς@acme.example"); got != want {
		t.Fatalf("Σ and ς must normalise together: %q != %q", got, want)
	}
	if got, want := NormalizeEmail("Σ@acme.example"), "σ@acme.example"; got != want {
		t.Fatalf("Σ normalised to %q, want %q", got, want)
	}
	if NormalizeEmail("İlker@acme.example") == NormalizeEmail("ilker@acme.example") {
		t.Fatal("İlker and ilker are distinct mailboxes and must not share a key")
	}
	for _, in := range []string{"  İlker@ACME.example  ", "Σ@acme.example", "ς@ACME.EXAMPLE"} {
		once := NormalizeEmail(in)
		if twice := NormalizeEmail(once); twice != once {
			t.Fatalf("NormalizeEmail not idempotent for %q: %q -> %q", in, once, twice)
		}
	}
}
