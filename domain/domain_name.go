package domain

import (
	"errors"
	"regexp"
	"strings"

	"golang.org/x/net/idna"
)

// ErrInvalidDomain is returned when a domain name cannot be canonicalized.
// It lives in this leaf package so both auth (which verifies DNS TXT
// records) and the repository backends (which persist organization-domain
// claims) share one canonical form and one error.
var ErrInvalidDomain = errors.New("yauth: invalid domain name")

var (
	idnaRelaxed     = idna.New(idna.MapForLookup(), idna.BidiRule(), idna.StrictDomainName(false))
	relaxedDomainRE = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)*$`)
)

// CanonicalizeDomain normalizes a DNS domain name for comparison and
// persistence: surrounding whitespace is trimmed, trailing root dots are
// stripped, the name is lowercased, and non-ASCII labels are punycode-encoded
// via idna.Lookup.ToASCII ("münchen.de" → "xn--mnchen-3ya.de").
//
// The direction is fail-closed: an empty input or a name idna rejects returns
// ErrInvalidDomain, so callers treat it as "not proved" rather than falling
// back to the raw string. Comparison must always go through this helper on
// BOTH sides; a stored row written before canonicalization existed (raw
// Unicode or with a trailing dot) will not match its canonical form until
// re-saved — a miss, never a false allow.
//
// The result is a fixed point: CanonicalizeDomain(x) is itself accepted by
// CanonicalizeDomain and maps to the same value. Inputs whose IDNA output is
// not a valid IDNA input (for example a label whose A-label decodes to
// something IDNA2008 disallows) are rejected rather than returned in a form
// that a second call cannot parse.
func CanonicalizeDomain(s string) (string, error) {
	first, err := canonicalizeDomainOnce(s)
	if err != nil {
		return "", err
	}
	// Enforce closure: the output must itself be a valid input. This catches
	// the one-way mappings (e.g. U+2135 ALEF SYMBOL) whose A-label IDNA
	// accepts on the way in but refuses on the way out.
	second, err := canonicalizeDomainOnce(first)
	if err != nil {
		return "", ErrInvalidDomain
	}
	return second, nil
}

func canonicalizeDomainOnce(s string) (string, error) {
	t := strings.TrimSpace(s)
	// Strip ONE trailing root dot: "acme.com." and "acme.com" name the same
	// node, but "acme.com.." has an empty label and must stay rejected.
	// (Outputs such as "a.a." produced from an ideographic full stop are
	// normalized by the post-ToASCII TrimRight below, where removing the
	// separator is correct because IDNA already accounted for it.)
	t = strings.TrimSuffix(t, ".")
	t = strings.ToLower(t)
	if t == "" || strings.HasPrefix(t, ".") || strings.HasSuffix(t, ".") || strings.Contains(t, "..") {
		return "", ErrInvalidDomain
	}
	ascii, err := idna.Lookup.ToASCII(t)
	if err != nil {
		// The strict (STD3) profile rejects "_", which is legal in DNS
		// names and in real mail domains (my_corp.example). Retry with the
		// relaxed profile, then re-impose an explicit hostname-ish
		// alphabet so the relaxation admits underscores and nothing else
		// (no spaces, slashes, or other injection characters).
		relaxed, rerr := idnaRelaxed.ToASCII(t)
		if rerr != nil || !relaxedDomainRE.MatchString(strings.ToLower(relaxed)) {
			return "", ErrInvalidDomain
		}
		ascii = relaxed
	}
	ascii = strings.ToLower(strings.TrimRight(strings.TrimSpace(ascii), "."))
	if ascii == "" || strings.Contains(ascii, "..") || strings.HasPrefix(ascii, ".") ||
		strings.HasSuffix(ascii, ".") {
		return "", ErrInvalidDomain // empty label
	}
	return ascii, nil
}
