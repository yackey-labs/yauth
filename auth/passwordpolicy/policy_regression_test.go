package passwordpolicy

import (
	"errors"
	"testing"
)

// TestCheck_LengthIsCharactersNotBytes pins the documented unit. len() let a
// two-emoji password satisfy MinLength 8 (8 bytes, 2 characters) and rejected
// 40 two-byte runes at MaxLength 72.
func TestCheck_LengthIsCharactersNotBytes(t *testing.T) {
	short := Policy{MinLength: 8}
	for _, pw := range []string{"😀😀", "éééé", "日本語日本"} {
		if err := short.Check(pw); !errors.Is(err, ErrPolicyTooShort) {
			t.Errorf("MinLength=8 accepted %q (%d characters): %v", pw, len([]rune(pw)), err)
		}
	}
	long := Policy{MaxLength: 2}
	if err := long.Check("éé"); err != nil {
		t.Errorf("MaxLength=2 rejected 2 two-byte characters: %v", err)
	}
}
