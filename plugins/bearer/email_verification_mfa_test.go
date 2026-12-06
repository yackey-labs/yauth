package bearer

import (
	"net/http"
	"strings"
	"testing"

	"github.com/yackey-labs/yauth/events"
)

// The pending challenge outlives the /token call that opened it, so the
// second leg asks the verification question again: an address that stopped
// being verified in between (an email change, say) gets no tokens.
func TestTokenMFA_RefusesAnAccountThatIsNoLongerVerified(t *testing.T) {
	h, fr, user := newHarness(t)
	h.host.requireEmailVerification = true
	u := fr.users[user.ID]
	u.EmailVerified = true
	fr.users[user.ID] = u
	mustPassword(t, fr, user.ID, "pw")
	h.host.RegisterEventGate(requireMfaOn("pending-abc"))
	h.host.RegisterMFAVerifier(&stubVerifier{users: fr, userID: user.ID, pending: "pending-abc", code: "123456"})

	resp := h.do(t, "POST", "/token", `{"email":"alice@example.com","password":"pw"}`, nil)
	pending := decodeIssue(t, resp.Body.Bytes()).PendingSessionID
	if pending == "" {
		t.Fatalf("setup: expected a pending session, got %d %s", resp.Code, resp.Body.String())
	}

	u.EmailVerified = false
	fr.users[user.ID] = u

	resp = h.do(t, "POST", "/token/mfa", `{"pending_session_id":"`+pending+`","code":"123456"}`, nil)
	if resp.Code != http.StatusForbidden || !strings.Contains(resp.Body.String(), "verify your email before logging in") {
		t.Fatalf("expected 403 verify your email, got %d %s", resp.Code, resp.Body.String())
	}
	if len(fr.refreshTokens) != 0 {
		t.Fatalf("refused exchange minted %d refresh tokens; want 0", len(fr.refreshTokens))
	}
	if !emittedLoginFailed(h.host.emitted, "email-unverified") {
		t.Fatalf("expected a login.failed with reason email-unverified")
	}
}

func emittedLoginFailed(emitted []events.AuthEvent, reason string) bool {
	for _, e := range emitted {
		if e.Type == events.EventLoginFailed && e.Reason != nil && *e.Reason == reason {
			return true
		}
	}
	return false
}

func TestToken_RefusesAnUnverifiedAccountWhenTheHostSaysSo(t *testing.T) {
	h, fr, user := newHarness(t)
	h.host.requireEmailVerification = true
	mustPassword(t, fr, user.ID, "pw")

	resp := h.do(t, "POST", "/token", `{"email":"alice@example.com","password":"pw"}`, nil)
	if resp.Code != http.StatusForbidden || !strings.Contains(resp.Body.String(), "verify your email before logging in") {
		t.Fatalf("expected 403 verify your email, got %d %s", resp.Code, resp.Body.String())
	}
	if len(fr.refreshTokens) != 0 {
		t.Fatalf("refused /token minted %d refresh tokens; want 0", len(fr.refreshTokens))
	}
	if !emittedLoginFailed(h.host.emitted, "email-unverified") {
		t.Fatalf("expected a login.failed with reason email-unverified")
	}
}
