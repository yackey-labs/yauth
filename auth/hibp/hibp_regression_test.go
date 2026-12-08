package hibp

import "testing"

// TestParseResponse_NegativeCountFailsClosed pins the malformed-count rule:
// callers treat count > 0 as breached, so a negative parse used to fail open.
func TestParseResponse_NegativeCountFailsClosed(t *testing.T) {
	for _, body := range []string{"ABC:-1\n", "ABC:-5\n", "ABC: -2147483648\n"} {
		if got := parseResponse("ABC", body); got <= 0 {
			t.Errorf("parseResponse(%q) = %d, want a positive fail-closed count", body, got)
		}
	}
}
