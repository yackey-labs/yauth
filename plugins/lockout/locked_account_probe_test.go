package lockout_test

// A locked account must not be an answer an anonymous caller can read off
// /login. Locking needs only a few wrong guesses at an address, so if a locked
// address answered differently from one with no account, anyone could find
// out who has an account by guessing wrongly a few times. The lock is still
// enforced; it just looks like the unknown-address answer to a caller who has
// proved nothing.

import (
	"context"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/yackey-labs/yauth/events"
	"github.com/yackey-labs/yauth/plugins/lockout"
)

const (
	probedAccount  = "probed@example.com"
	probedPassword = "correct horse battery staple"
	noSuchAccount  = "nobody@example.com"
)

type loginAnswer struct {
	status int
	body   string
}

func loginOnce(t *testing.T, srvURL, email, password string) loginAnswer {
	t.Helper()
	res := postJSON(t, &http.Client{Timeout: 10 * time.Second}, srvURL+"/api/auth/login", map[string]string{
		"email": email, "password": password,
	})
	return loginAnswer{status: res.StatusCode, body: drain(res)}
}

func lockProbedAccount(t *testing.T, srvURL string, maxAttempts int) {
	t.Helper()
	for range maxAttempts {
		loginOnce(t, srvURL, probedAccount, "wrong-guess-xx")
	}
}

func TestLogin_LockedAccountAnswersLikeAnUnknownAddress(t *testing.T) {
	srv, _, _ := newAdminStateServer(t, lockout.Config{MaxAttempts: 3, LockoutDurations: []time.Duration{time.Hour}})
	register(t, srv, &http.Client{}, probedAccount, probedPassword)
	lockProbedAccount(t, srv.URL, 3)

	unknown := loginOnce(t, srv.URL, noSuchAccount, "wrong-guess-xx")
	if unknown.status != http.StatusUnauthorized {
		t.Fatalf("precondition: an unknown address got %d (%s), want 401", unknown.status, unknown.body)
	}

	if got := loginOnce(t, srv.URL, probedAccount, "wrong-guess-xx"); got != unknown {
		t.Fatalf("a wrong password on a LOCKED account answered %d %s; an unknown address answers %d %s — "+
			"the difference tells an anonymous caller the address has an account", got.status, got.body, unknown.status, unknown.body)
	}
	if got := loginOnce(t, srv.URL, probedAccount, probedPassword); got != unknown {
		t.Fatalf("the RIGHT password on a locked account answered %d %s; it must be refused exactly like an unknown address (%d %s)",
			got.status, got.body, unknown.status, unknown.body)
	}
}

// The unknown-address branch pays a full Argon2id verify, so a locked account
// must too: a refusal that returns before any hashing work is the same
// answer, read off the clock instead of the body. Samples are interleaved and
// the FASTEST of each is compared, because background load only ever adds
// time: the minimum is the cost of the work itself. The gap this guards
// against is two orders of magnitude, so the 3x margin is not a tuning knob.
func TestLogin_LockedAccountTakesAsLongAsAnUnknownAddress(t *testing.T) {
	srv, _, _ := newAdminStateServer(t, lockout.Config{MaxAttempts: 3, LockoutDurations: []time.Duration{time.Hour}})
	register(t, srv, &http.Client{}, probedAccount, probedPassword)
	lockProbedAccount(t, srv.URL, 3)

	timed := func(email string) time.Duration {
		start := time.Now()
		loginOnce(t, srv.URL, email, "wrong-guess-xx")
		return time.Since(start)
	}
	const samples = 5
	var locked, unknown []time.Duration
	for range samples {
		unknown = append(unknown, timed(noSuchAccount))
		locked = append(locked, timed(probedAccount))
	}
	fastestLocked, fastestUnknown := slices.Min(locked), slices.Min(unknown)
	if fastestLocked*3 < fastestUnknown {
		t.Fatalf("a locked account answered in %v at best, an unknown address in %v — the locked refusal skips the hashing work the unknown branch pays",
			fastestLocked, fastestUnknown)
	}
}

// A caller who has already proved who they are — a session, a consumed magic
// link, a passkey, an external IdP — learns nothing new from being told the
// account is locked, and needs to know why they are refused. Those flows put
// the UserID on login.attempt and keep the explicit 429.
func TestLoginAttempt_ProvenIdentityStillToldTheAccountIsLocked(t *testing.T) {
	srv, r, ya := newAdminStateServer(t, lockout.Config{MaxAttempts: 3, LockoutDurations: []time.Duration{time.Hour}})
	register(t, srv, &http.Client{}, probedAccount, probedPassword)
	lockProbedAccount(t, srv.URL, 3)

	u, err := r.GetUserByEmail(context.Background(), probedAccount)
	if err != nil {
		t.Fatalf("lookup: %v", err)
	}
	dec, err := ya.Emit(context.Background(), events.AuthEvent{
		Type:   events.EventLoginAttempt,
		UserID: &u.ID,
		Email:  &u.Email,
	})
	if err != nil {
		t.Fatalf("Emit: %v", err)
	}
	if dec.Kind != events.DecisionKindBlock || dec.BlockStatus != http.StatusTooManyRequests || dec.BlockMessage != "Account locked" {
		t.Fatalf("login.attempt with a proven UserID on a locked account decided %+v; want Block 429 \"Account locked\"", dec)
	}
}
