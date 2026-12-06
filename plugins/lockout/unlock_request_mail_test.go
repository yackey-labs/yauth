package lockout_test

// POST /account/request-unlock mails a single-use unlock link to whoever owns
// the address in the body. It is anonymous, so it must behave like
// /forgot-password: the response must not depend on whether the address has
// an account (in body or in time), one inbox must not absorb every client
// IP's budget, and a fresh link must retire the ones before it.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	yauth "github.com/yackey-labs/yauth"
	"github.com/yackey-labs/yauth/domain"
	"github.com/yackey-labs/yauth/plugins/emailpassword"
	"github.com/yackey-labs/yauth/plugins/lockout"
	"github.com/yackey-labs/yauth/repo/memrepo"
)

// gatedUnlockMailer records every unlock link and, when gate is set, holds
// each send open until the gate closes, standing in for a slow SMTP relay.
type gatedUnlockMailer struct {
	mu    sync.Mutex
	links []string

	gate    chan struct{}
	entered chan struct{}
	once    sync.Once

	panicOnFirst bool
}

func (m *gatedUnlockMailer) SendUnlockToken(_ context.Context, _, link string) error {
	m.mu.Lock()
	m.links = append(m.links, link)
	first := len(m.links) == 1
	m.mu.Unlock()
	if m.panicOnFirst && first {
		panic("custom mailer bug")
	}
	if m.gate != nil {
		m.once.Do(func() { close(m.entered) })
		select {
		case <-m.gate:
		case <-time.After(10 * time.Second):
		}
	}
	return nil
}

func (m *gatedUnlockMailer) count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.links)
}

func (m *gatedUnlockMailer) link(i int) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.links[i]
}

// newProxiedUnlockServer trusts X-Forwarded-For from loopback, so each request
// can present its own client IP to the per-IP limiter.
func newProxiedUnlockServer(t *testing.T, m *gatedUnlockMailer) *httptest.Server {
	t.Helper()
	cfg := yauth.NewDefaultConfig()
	cfg.TrustedProxies = []string{"private"}
	ya, err := yauth.New(memrepo.New(), cfg).
		WithPlugin(emailpassword.New(emailpassword.Config{HIBPCheck: false, HIBPCheckSet: true})).
		WithPlugin(lockout.New(lockout.Config{Mailer: m, LinkBaseURL: "https://example.test/unlock"})).
		Build()
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	mux := http.NewServeMux()
	mux.Handle("/api/auth/", http.StripPrefix("/api/auth", ya.Router()))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func requestUnlockFrom(t *testing.T, cl *http.Client, srv *httptest.Server, email, clientIP string) (int, string, error) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/auth/account/request-unlock",
		strings.NewReader(`{"email":"`+email+`"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Forwarded-For", clientIP)
	res, err := cl.Do(req)
	if err != nil {
		return 0, "", err
	}
	return res.StatusCode, drain(res), nil
}

func waitForSends(t *testing.T, m *gatedUnlockMailer, n int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for m.count() < n {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %d unlock mails; got %d", n, m.count())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// settleSends waits until the send count stops moving, which is what an
// upper-bound assertion needs.
func settleSends(m *gatedUnlockMailer) {
	deadline := time.Now().Add(2 * time.Second)
	prev := -1
	for time.Now().Before(deadline) {
		n := m.count()
		if n == prev {
			return
		}
		prev = n
		time.Sleep(50 * time.Millisecond)
	}
}

func TestRequestUnlock_ThrottledPerRecipientAcrossClientIPs(t *testing.T) {
	m := &gatedUnlockMailer{}
	srv := newProxiedUnlockServer(t, m)
	const victim = "flooded@example.com"
	register(t, srv, &http.Client{}, victim, "correct horse battery staple")

	cl := &http.Client{Timeout: 5 * time.Second}
	var first string
	for i := range 12 {
		ip := "198.51.100." + itoa(i+1)
		status, body, err := requestUnlockFrom(t, cl, srv, victim, ip)
		if err != nil {
			t.Fatalf("request-unlock from %s: %v", ip, err)
		}
		if status != http.StatusOK {
			t.Fatalf("request-unlock from %s: got %d (%s) — a throttled caller must still get the neutral 200", ip, status, body)
		}
		if first == "" {
			first = body
		} else if body != first {
			t.Errorf("body from %s differs from the first (%q vs %q) — the throttle is observable", ip, body, first)
		}
	}

	settleSends(m)
	if m.count() < 1 {
		t.Fatalf("no unlock mail was delivered at all — the throttle cannot be satisfied by sending nothing")
	}
	if got := m.count(); got > 5 {
		t.Fatalf("%d unlock mails were delivered to %s from 12 distinct client IPs", got, victim)
	}
}

func TestRequestUnlock_AnswersKnownAddressWithoutWaitingForTheMailer(t *testing.T) {
	m := &gatedUnlockMailer{gate: make(chan struct{}), entered: make(chan struct{})}
	srv := newProxiedUnlockServer(t, m)
	const known = "slow-relay@example.com"
	register(t, srv, &http.Client{}, known, "correct horse battery staple")
	defer close(m.gate)

	cl := &http.Client{Timeout: 2 * time.Second}
	status, knownBody, err := requestUnlockFrom(t, cl, srv, known, "198.51.100.50")
	if err != nil {
		t.Fatalf("request-unlock for a KNOWN address did not answer while the mailer was still sending: %v — "+
			"the response time tells an anonymous caller the address has an account", err)
	}
	if status != http.StatusOK {
		t.Fatalf("request-unlock (known): %d (%s)", status, knownBody)
	}
	select {
	case <-m.entered:
	case <-time.After(2 * time.Second):
		t.Fatalf("no send was ever attempted — the handler returned 200 without mailing anything")
	}

	status, unknownBody, err := requestUnlockFrom(t, cl, srv, "nobody@example.com", "198.51.100.51")
	if err != nil || status != http.StatusOK {
		t.Fatalf("request-unlock (unknown): %d err=%v", status, err)
	}
	if knownBody != unknownBody {
		t.Fatalf("known and unknown addresses got different bodies: %q vs %q", knownBody, unknownBody)
	}
}

// slowUnlockTokenRepo holds every unlock-token write open until gate closes,
// standing in for a database round trip. Only a known address reaches these
// writes, so a response that waits on them is slower for a known address.
type slowUnlockTokenRepo struct {
	*memrepo.Repo
	gate chan struct{}
	once sync.Once
}

func (r *slowUnlockTokenRepo) release() { r.once.Do(func() { close(r.gate) }) }

func (r *slowUnlockTokenRepo) wait() {
	select {
	case <-r.gate:
	case <-time.After(10 * time.Second):
	}
}

func (r *slowUnlockTokenRepo) DeleteAllUnlockTokensForUser(ctx context.Context, userID string) (int64, error) {
	r.wait()
	return r.Repo.DeleteAllUnlockTokensForUser(ctx, userID)
}

func (r *slowUnlockTokenRepo) CreateUnlockToken(ctx context.Context, in domain.NewUnlockToken) error {
	r.wait()
	return r.Repo.CreateUnlockToken(ctx, in)
}

func TestRequestUnlock_AnswersKnownAddressWithoutWaitingForTokenWrites(t *testing.T) {
	r := &slowUnlockTokenRepo{Repo: memrepo.New(), gate: make(chan struct{})}
	m := &gatedUnlockMailer{}
	ya, err := yauth.New(r, yauth.NewDefaultConfig()).
		WithPlugin(emailpassword.New(emailpassword.Config{HIBPCheck: false, HIBPCheckSet: true})).
		WithPlugin(lockout.New(lockout.Config{Mailer: m, LinkBaseURL: "https://example.test/unlock"})).
		Build()
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	mux := http.NewServeMux()
	mux.Handle("/api/auth/", http.StripPrefix("/api/auth", ya.Router()))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	t.Cleanup(r.release)

	const known = "slow-store@example.com"
	register(t, srv, &http.Client{}, known, "correct horse battery staple")

	cl := &http.Client{Timeout: 2 * time.Second}
	status, knownBody, err := requestUnlockFrom(t, cl, srv, known, "198.51.100.70")
	if err != nil {
		t.Fatalf("request-unlock for a KNOWN address waited on the unlock-token writes: %v — "+
			"an unknown address never makes them, so the response time tells an anonymous caller the address has an account", err)
	}
	if status != http.StatusOK {
		t.Fatalf("request-unlock (known): %d (%s)", status, knownBody)
	}
	_, unknownBody, err := requestUnlockFrom(t, cl, srv, "nobody@example.com", "198.51.100.71")
	if err != nil {
		t.Fatalf("request-unlock (unknown): %v", err)
	}
	if knownBody != unknownBody {
		t.Fatalf("known and unknown addresses got different bodies: %q vs %q", knownBody, unknownBody)
	}

	r.release()
	waitForSends(t, m, 1)
}

// The send runs on a detached goroutine, where a panic is not recovered by
// the HTTP server: a buggy custom Mailer would take the whole process down,
// where on the request goroutine it failed one request.
func TestRequestUnlock_PanickingMailerDoesNotCrashTheServer(t *testing.T) {
	m := &gatedUnlockMailer{panicOnFirst: true}
	srv := newProxiedUnlockServer(t, m)
	const email = "buggy-mailer@example.com"
	register(t, srv, &http.Client{}, email, "correct horse battery staple")

	cl := &http.Client{Timeout: 5 * time.Second}
	for i, ip := range []string{"198.51.100.80", "198.51.100.81"} {
		if status, body, err := requestUnlockFrom(t, cl, srv, email, ip); err != nil || status != http.StatusOK {
			t.Fatalf("request-unlock %d: %d (%s) err=%v", i+1, status, body, err)
		}
		waitForSends(t, m, i+1)
	}
}

func TestRequestUnlock_NewLinkRetiresEarlierOnes(t *testing.T) {
	m := &gatedUnlockMailer{}
	srv := newProxiedUnlockServer(t, m)
	const email = "twice@example.com"
	register(t, srv, &http.Client{}, email, "correct horse battery staple")

	cl := &http.Client{Timeout: 5 * time.Second}
	for i, ip := range []string{"198.51.100.60", "198.51.100.61"} {
		if status, body, err := requestUnlockFrom(t, cl, srv, email, ip); err != nil || status != http.StatusOK {
			t.Fatalf("request-unlock %d: %d (%s) err=%v", i+1, status, body, err)
		}
		waitForSends(t, m, i+1)
	}

	unlock := func(link string) int {
		res := postJSON(t, cl, srv.URL+"/api/auth/account/unlock", map[string]string{"token": tokenFromLink(link)})
		defer res.Body.Close()
		return res.StatusCode
	}
	if got := unlock(m.link(0)); got != http.StatusUnauthorized {
		t.Fatalf("the first unlock link still works after a newer one was issued: got %d, want 401", got)
	}
	if got := unlock(m.link(1)); got != http.StatusOK {
		t.Fatalf("the newest unlock link does not work: got %d, want 200", got)
	}
}
