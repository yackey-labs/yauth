package domain

import (
	"strings"

	"golang.org/x/text/cases"
)

var caseFolder = cases.Fold()

// FoldCase applies Unicode full case folding. It is the comparison rule for
// identity strings: ASCII lowercasing is not enough, because simple lowercase
// collapses distinct letters (U+0130 LATIN CAPITAL LETTER I WITH DOT ABOVE
// lowercases to ASCII "i") and fails to unify case-fold-equal ones (Σ and ς
// both fold to σ). The storage key and every lookup use this one function.
func FoldCase(s string) string {
	return caseFolder.String(s)
}

// NormalizeEmail returns the canonical stored form of an email address:
// trimmed of surrounding whitespace and Unicode case-folded.
//
// It exists because twelve handler call sites were already doing exactly this
// — signup, login, magic link, forgot/reset, bearer, admin-create, social
// login, SSO and SCIM all fold before they look anything up — while the
// repositories underneath them did not. repo.CreateUser is public API and
// wrote whatever it was handed, and Postgres carried a case-SENSITIVE
// UNIQUE (email) over a case-sensitive `WHERE email = $1`. The invariant held
// for exactly as long as every caller remembered it.
//
// One mixed-case row breaks two things at once: its owner can no longer log in
// (their address is folded on the way in and stops matching what is stored),
// and the folded form of their address becomes free for anybody else to
// register — a shadow account for an identity that is already taken, on a
// deployment where email IS the identity.
//
// Every repository backend applies this on write AND on lookup, so the
// guarantee no longer depends on caller discipline. It is deliberately only
// case and whitespace: no plus-address stripping, no dot folding, and no
// Unicode-confusable mapping beyond case. The local part is folded because
// every mailbox provider treats its own local part case-insensitively; a
// deployment that needs SMTPUTF8-distinct local parts must reject non-ASCII
// addresses at its boundary (the ASCII path is unchanged by full folding).
func NormalizeEmail(email string) string {
	return FoldCase(strings.TrimSpace(email))
}
