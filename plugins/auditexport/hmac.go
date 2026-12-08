package auditexport

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"time"
)

// ComputeHMACSignature returns the hex-encoded HMAC-SHA256 of
// "<unixTS>.<body>" using secret as the key. The receiver MUST use the
// same input recipe — Stripe-style — so a captured signature cannot be
// replayed against a different body.
func ComputeHMACSignature(secret string, unixTS int64, body []byte) string {
	// No key material, no answer. This closes an asymmetry with the other half
	// of the exported pair: VerifyHMACSignature has always refused an empty
	// secret (ErrEmptySecret, below), while this one happily keyed HMAC with ""
	// and handed back a well-formed 64-hex value. docs/audit-export/webhook.md
	// points integrators at this helper, and the ones who write the comparison
	// by hand rather than calling VerifyHMACSignature would, with their secret
	// unset, compute an `expected` that anyone on the internet can reproduce
	// from the public recipe — accepting every forged delivery while believing
	// they verified. "" is not a signature, so no constant-time compare against
	// a real header can succeed on it.
	//
	// The return type stays `string` on purpose: this is exported and
	// documented, and both internal callers are already guarded (the dispatcher
	// only signs inside `if secret != ""`, and VerifyHMACSignature reaches it
	// only past the ErrEmptySecret check), so switching to (string, error) would
	// break downstream receivers to buy nothing.
	if secret == "" {
		return ""
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(strconv.FormatInt(unixTS, 10)))
	mac.Write([]byte("."))
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}

// VerifyError surfaces the reason a signature was rejected. Consumers
// MUST treat anything other than nil as a hard failure — never log the
// error message into a publicly-accessible place since it can be used to
// fingerprint the signing key.
type VerifyError struct {
	Reason string
}

func (e *VerifyError) Error() string {
	return "auditexport: signature " + e.Reason
}

// Sentinel verify errors. Tests compare against these via errors.Is.
var (
	ErrMalformedHeader   = &VerifyError{Reason: "malformed header"}
	ErrStaleSignature    = &VerifyError{Reason: "outside accepted window"}
	ErrSignatureMismatch = &VerifyError{Reason: "does not match body"}

	// ErrEmptySecret is returned when the caller passes no key material.
	// This helper is exported for downstream receivers, and it used to
	// happily HMAC with the empty key: a consumer whose
	// YAUTH_AUDIT_HMAC_SECRET env var was unset verified every payload
	// against a key the whole world knows, and got nil back. Failing open on
	// missing key material is worse than not verifying at all, because the
	// receiver believes it verified.
	ErrEmptySecret = &VerifyError{Reason: "verified with an empty secret"}
)

// VerifyHMACSignature is the receiver-side verification helper. Tests in
// downstream apps use this to validate the webhook contract.
//
// header is the raw X-Yauth-Signature header value, e.g.
// "t=1700000000,v1=<hex>". window is the max accepted timestamp drift
// from now; 5 minutes mirrors Stripe's webhook contract.
//
// Returns nil on success, or one of the sentinel VerifyError values
// wrapped under (errors.Is) so callers can branch on the failure mode
// without parsing strings.
func VerifyHMACSignature(secret string, header string, body []byte, now time.Time, window time.Duration) error {
	// Before any parsing: with no key there is nothing to verify against, and
	// an attacker who knows the (documented) recipe can compute a signature
	// the receiver would accept. Refuse rather than authenticate.
	if secret == "" {
		return ErrEmptySecret
	}
	var (
		ts     int64
		tsSet  bool
		sigHex string
		sigSet bool
	)
	for _, part := range strings.Split(header, ",") {
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		switch strings.TrimSpace(k) {
		case "t":
			n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
			if err != nil {
				continue
			}
			ts = n
			tsSet = true
		case "v1":
			sigHex = strings.TrimSpace(v)
			sigSet = true
		}
	}
	if !tsSet || !sigSet {
		return ErrMalformedHeader
	}
	// Drift check. Compute the magnitude in uint64: negating a signed
	// difference overflows at MinInt64, which used to leave drift negative
	// and accept an out-of-window signature. A true difference beyond
	// MaxInt64 becomes a huge uint64 and is correctly stale.
	nowUnix := now.Unix()
	var drift uint64
	if nowUnix >= ts {
		drift = uint64(nowUnix) - uint64(ts)
	} else {
		drift = uint64(ts) - uint64(nowUnix)
	}
	if drift > uint64(window.Seconds()) {
		return ErrStaleSignature
	}
	// Constant-time compare. Hex is case-insensitive on the wire; the
	// sender's uppercase signature used to be rejected even though it
	// encoded the same bytes.
	expected := ComputeHMACSignature(secret, ts, body)
	if !hmac.Equal([]byte(expected), []byte(strings.ToLower(sigHex))) {
		return ErrSignatureMismatch
	}
	return nil
}

// Is implements errors.Is matching for VerifyError. Treats Reason as the
// identity so the sentinel values match instances constructed elsewhere
// with the same reason string.
func (e *VerifyError) Is(target error) bool {
	var ve *VerifyError
	if errors.As(target, &ve) {
		return ve.Reason == e.Reason
	}
	return false
}
