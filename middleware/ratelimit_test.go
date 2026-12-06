package middleware

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/yackey-labs/yauth/domain"
	"github.com/yackey-labs/yauth/humaapi"
	"github.com/yackey-labs/yauth/repo/memrepo"
)

// stubRateLimitRepo is a minimal RateLimitRepository test double. It
// records each (key, limit, window) tuple and returns whatever
// CheckRateLimitFn produces. Keeping it scoped to ratelimit_test.go
// avoids polluting the broader fakeRepo in middleware_test.go.
type stubRateLimitRepo struct {
	calls     []rlCall
	checkFunc func(key string, limit int, window time.Duration) (domain.RateLimitResult, error)
}

type rlCall struct {
	key    string
	limit  int
	window time.Duration
}

func (s *stubRateLimitRepo) CheckRateLimit(_ context.Context, key string, limit int, window time.Duration) (domain.RateLimitResult, error) {
	s.calls = append(s.calls, rlCall{key: key, limit: limit, window: window})
	if s.checkFunc != nil {
		return s.checkFunc(key, limit, window)
	}
	return domain.RateLimitResult{Allowed: true, Remaining: limit, RetryAfter: 0}, nil
}

func TestRateLimit_Allowed(t *testing.T) {
	stub := &stubRateLimitRepo{
		checkFunc: func(_ string, limit int, _ time.Duration) (domain.RateLimitResult, error) {
			return domain.RateLimitResult{Allowed: true, Remaining: limit - 1}, nil
		},
	}
	called := false
	h := RateLimit(stub, "login", 10, time.Minute)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodPost, "/login", nil)
	req.RemoteAddr = "203.0.113.5:54321"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if !called {
		t.Fatalf("expected next handler to be called when allowed")
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	if got := rec.Header().Get("X-RateLimit-Remaining"); got != "9" {
		t.Errorf("X-RateLimit-Remaining: want 9, got %q", got)
	}
	if got := rec.Header().Get("X-RateLimit-Limit"); got != "10" {
		t.Errorf("X-RateLimit-Limit: want 10, got %q", got)
	}

	if len(stub.calls) != 1 {
		t.Fatalf("expected 1 CheckRateLimit call, got %d", len(stub.calls))
	}
	if stub.calls[0].key != "login:203.0.113.5" {
		t.Errorf("key: want login:203.0.113.5, got %q", stub.calls[0].key)
	}
	if stub.calls[0].limit != 10 {
		t.Errorf("limit: want 10, got %d", stub.calls[0].limit)
	}
	if stub.calls[0].window != time.Minute {
		t.Errorf("window: want 1m, got %v", stub.calls[0].window)
	}
}

func TestRateLimit_Blocked(t *testing.T) {
	stub := &stubRateLimitRepo{
		checkFunc: func(_ string, _ int, _ time.Duration) (domain.RateLimitResult, error) {
			return domain.RateLimitResult{Allowed: false, Remaining: 0, RetryAfter: 30 * time.Second}, nil
		},
	}
	called := false
	h := RateLimit(stub, "register", 5, time.Minute)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodPost, "/register", nil)
	req.RemoteAddr = "198.51.100.7:1234"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if called {
		t.Fatalf("next handler must not run when blocked")
	}
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429, got %d", rec.Code)
	}
	if got := rec.Header().Get("X-RateLimit-Remaining"); got != "0" {
		t.Errorf("X-RateLimit-Remaining: want 0, got %q", got)
	}
	if got := rec.Header().Get("Retry-After"); got != "30" {
		t.Errorf("Retry-After: want 30, got %q", got)
	}
}

// wantRateLimitBody is the exact RFC 9457 body the limiter writes when a
// bucket is exhausted with 30s left on the window. Field set and ORDER come
// from huma.ErrorModel as populated by huma.NewError (Type omitted because it
// is empty), plus the retry_after extension member — so a client parses the
// SAME {title,status,detail} envelope here as for every other yauth error,
// including the lockout plugin's own 429 on these very routes.
//
// It was `Too Many Requests\n` as text/plain through v0.44.0, which meant a
// client doing JSON.parse(body) before checking res.ok surfaced the parser's
// syntax error to the user instead of the throttle.
const wantRateLimitBody = `{"title":"Too Many Requests","status":429,"detail":"rate limit exceeded","retry_after":30}` + "\n"

// blockedStub returns a repo double that refuses every request with 30s left.
func blockedStub() *stubRateLimitRepo {
	return &stubRateLimitRepo{
		checkFunc: func(_ string, _ int, _ time.Duration) (domain.RateLimitResult, error) {
			return domain.RateLimitResult{Allowed: false, Remaining: 0, RetryAfter: 30 * time.Second}, nil
		},
	}
}

// The block response must be problem+json, not text/plain — and the
// Retry-After / X-RateLimit-* headers must survive the change untouched,
// because operators and SDK backoff logic read them.
func TestRateLimit_BlockedBodyIsProblemJSON(t *testing.T) {
	h := RateLimit(blockedStub(), "register", 5, time.Minute)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodPost, "/register", nil)
	req.RemoteAddr = "198.51.100.7:1234"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429, got %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/problem+json" {
		t.Errorf("Content-Type: want application/problem+json, got %q", ct)
	}
	if got := rec.Body.String(); got != wantRateLimitBody {
		t.Errorf("body:\n got %q\nwant %q", got, wantRateLimitBody)
	}
	// The headers are the contract this change must NOT touch.
	if got := rec.Header().Get("Retry-After"); got != "30" {
		t.Errorf("Retry-After: want 30, got %q", got)
	}
	if got := rec.Header().Get("X-RateLimit-Limit"); got != "5" {
		t.Errorf("X-RateLimit-Limit: want 5, got %q", got)
	}
	if got := rec.Header().Get("X-RateLimit-Remaining"); got != "0" {
		t.Errorf("X-RateLimit-Remaining: want 0, got %q", got)
	}
}

// The body's retry_after must track the Retry-After header, including the
// round-up to a one-second floor — a client reading either gets the same wait.
// Browsers on another origin can read ONLY the body: Retry-After and
// X-RateLimit-* are not CORS-safelisted and yauth exposes no extra headers.
func TestRateLimit_ProblemRetryAfterTracksHeader(t *testing.T) {
	stub := &stubRateLimitRepo{
		checkFunc: func(_ string, _ int, _ time.Duration) (domain.RateLimitResult, error) {
			return domain.RateLimitResult{Allowed: false, RetryAfter: 100 * time.Millisecond}, nil
		},
	}
	h := RateLimit(stub, "x", 1, time.Minute)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	req := httptest.NewRequest(http.MethodPost, "/", nil)
	req.RemoteAddr = "10.0.0.1:1"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	want := `{"title":"Too Many Requests","status":429,"detail":"rate limit exceeded","retry_after":1}` + "\n"
	if got := rec.Body.String(); got != want {
		t.Errorf("body:\n got %q\nwant %q", got, want)
	}
	if got := rec.Header().Get("Retry-After"); got != "1" {
		t.Errorf("Retry-After: want 1, got %q", got)
	}
}

// The two stacks must produce the SAME wire response for the same condition.
// RateLimitHuma passes the limiter's own response straight through rather than
// rendering via huma's error path, so this is the test that says the pass-through
// still lands on the shape huma itself would have produced. Byte-for-byte, plus
// the headers, plus the operation handler never running.
func TestRateLimitHuma_BlockedAgreesWithNetHTTPByteForByte(t *testing.T) {
	limiter := func() func(http.Handler) http.Handler {
		return RateLimit(blockedStub(), "probe", 5, time.Minute)
	}

	// net/http side.
	netRec := httptest.NewRecorder()
	netReq := httptest.NewRequest(http.MethodPost, "/probe", nil)
	netReq.RemoteAddr = "198.51.100.7:1234"
	limiter()(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})).ServeHTTP(netRec, netReq)

	// huma side: a real operation gated by RateLimitHuma.
	handlerRan := false
	mux := http.NewServeMux()
	api := humaapi.New(mux)
	huma.Register(api, huma.Operation{
		OperationID: "rateLimitProbe",
		Method:      http.MethodPost,
		Path:        "/probe",
		Middlewares: huma.Middlewares{RateLimitHuma(limiter())},
	}, func(context.Context, *struct{}) (*struct{}, error) {
		handlerRan = true
		return &struct{}{}, nil
	})
	humaReq := httptest.NewRequest(http.MethodPost, "/probe", nil)
	humaReq.RemoteAddr = "198.51.100.7:1234"
	humaRec := httptest.NewRecorder()
	mux.ServeHTTP(humaRec, humaReq)

	if handlerRan {
		t.Fatalf("operation handler ran despite the limiter blocking")
	}
	if humaRec.Code != netRec.Code {
		t.Fatalf("status mismatch: huma=%d net/http=%d", humaRec.Code, netRec.Code)
	}
	if got, want := humaRec.Header().Get("Content-Type"), netRec.Header().Get("Content-Type"); got != want {
		t.Errorf("Content-Type mismatch:\n huma     %q\n net/http %q", got, want)
	}
	if got, want := humaRec.Body.String(), netRec.Body.String(); got != want {
		t.Errorf("body mismatch:\n huma     %q\n net/http %q", got, want)
	}
	for _, h := range []string{"Retry-After", "X-RateLimit-Limit", "X-RateLimit-Remaining"} {
		if got, want := humaRec.Header().Get(h), netRec.Header().Get(h); got != want {
			t.Errorf("%s mismatch: huma=%q net/http=%q", h, got, want)
		}
	}
	// And both match the constant the docs publish.
	if humaRec.Body.String() != wantRateLimitBody {
		t.Errorf("huma body drifted from the documented shape:\n got %q\nwant %q",
			humaRec.Body.String(), wantRateLimitBody)
	}
}

func TestRateLimit_RetryAfterMinimumOneSecond(t *testing.T) {
	stub := &stubRateLimitRepo{
		checkFunc: func(_ string, _ int, _ time.Duration) (domain.RateLimitResult, error) {
			return domain.RateLimitResult{Allowed: false, Remaining: 0, RetryAfter: 100 * time.Millisecond}, nil
		},
	}
	h := RateLimit(stub, "x", 1, time.Minute)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodPost, "/", nil)
	req.RemoteAddr = "10.0.0.1:1"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if got := rec.Header().Get("Retry-After"); got != "1" {
		t.Errorf("Retry-After should round up to 1, got %q", got)
	}
}

func TestRateLimit_DisabledWhenMaxZero(t *testing.T) {
	stub := &stubRateLimitRepo{}
	called := false
	h := RateLimit(stub, "noop", 0, time.Minute)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodPost, "/", nil)
	req.RemoteAddr = "10.0.0.1:1"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if !called {
		t.Fatalf("next must run when limiter disabled")
	}
	if len(stub.calls) != 0 {
		t.Errorf("expected no CheckRateLimit call, got %d", len(stub.calls))
	}
}

func TestRateLimit_FailOpenOnRepoError(t *testing.T) {
	stub := &stubRateLimitRepo{
		checkFunc: func(_ string, _ int, _ time.Duration) (domain.RateLimitResult, error) {
			return domain.RateLimitResult{}, errBackend
		},
	}
	called := false
	h := RateLimit(stub, "login", 10, time.Minute)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodPost, "/login", nil)
	req.RemoteAddr = "10.0.0.1:1"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if !called {
		t.Fatalf("fail-open: next must run on repo error")
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
}

// The fail-open path must be LOUD: a dead rate-limit backend used to remove
// every throttle in the deployment with nothing in the log. The request still
// passes (fail-open is the contract), but a WARN naming the limiter must be
// emitted. The limiter name is unique per run because the throttle map
// (rateLimitWarns) is process-wide and would suppress a repeat within a minute.
func TestRateLimit_FailOpenLogsWarn(t *testing.T) {
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })

	stub := &stubRateLimitRepo{
		checkFunc: func(_ string, _ int, _ time.Duration) (domain.RateLimitResult, error) {
			return domain.RateLimitResult{}, errBackend
		},
	}
	name := fmt.Sprintf("warn-probe-%d", time.Now().UnixNano())
	called := false
	h := RateLimit(stub, name, 10, time.Minute)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodPost, "/login", nil)
	req.RemoteAddr = "10.0.0.1:1"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if !called || rec.Code != http.StatusOK {
		t.Fatalf("fail-open: next must run with 200 on repo error (called=%v code=%d)", called, rec.Code)
	}
	logs := buf.String()
	if !strings.Contains(logs, "failing open") || !strings.Contains(logs, name) {
		t.Errorf("fail-open WARN missing: want log naming limiter %q\n%s", name, logs)
	}
}

func TestRateLimit_KeyPerClient(t *testing.T) {
	stub := &stubRateLimitRepo{}
	h := RateLimit(stub, "login", 10, time.Minute)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	for i, addr := range []string{"203.0.113.1:1000", "203.0.113.2:1000", "203.0.113.1:1001"} {
		req := httptest.NewRequest(http.MethodPost, "/login", nil)
		req.RemoteAddr = addr
		h.ServeHTTP(httptest.NewRecorder(), req)
		_ = i
	}
	if len(stub.calls) != 3 {
		t.Fatalf("want 3 calls, got %d", len(stub.calls))
	}
	want := []string{"login:203.0.113.1", "login:203.0.113.2", "login:203.0.113.1"}
	for i, c := range stub.calls {
		if c.key != want[i] {
			t.Errorf("call %d key: want %q, got %q", i, want[i], c.key)
		}
	}
}

// errBackend is a sentinel used to drive the fail-open test; defining it
// here keeps the stub independent of yautherr.
var errBackend = stubErr("rate-limit backend down")

type stubErr string

func (s stubErr) Error() string { return string(s) }

// Compile-time guard: the stub must satisfy the repo interface this
// middleware actually consumes. (The full repo.Repository is too broad
// for this scoped test.)
var _ interface {
	CheckRateLimit(context.Context, string, int, time.Duration) (domain.RateLimitResult, error)
} = (*stubRateLimitRepo)(nil)

// An IPv6 client is normally handed a whole /64, so counting each address on
// its own gave one client 2^64 fresh buckets.
func TestRateLimit_IPv6AddressesInOneSlash64ShareABucket(t *testing.T) {
	stub := &stubRateLimitRepo{}
	h := RateLimit(stub, "login", 10, time.Minute)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	for _, addr := range []string{
		"[2001:db8:1:2::a]:1000",
		"[2001:db8:1:2:ffff:ffff:ffff:ffff]:1000",
		"[2001:db8:1:3::a]:1000",
		"203.0.113.1:1000",
		"203.0.113.2:1000",
		"[::ffff:203.0.113.3]:1000",
	} {
		req := httptest.NewRequest(http.MethodPost, "/login", nil)
		req.RemoteAddr = addr
		h.ServeHTTP(httptest.NewRecorder(), req)
	}

	want := []string{
		"login:2001:db8:1:2::/64",
		"login:2001:db8:1:2::/64",
		"login:2001:db8:1:3::/64",
		"login:203.0.113.1",
		"login:203.0.113.2",
		"login:203.0.113.3",
	}
	if len(stub.calls) != len(want) {
		t.Fatalf("want %d calls, got %d", len(want), len(stub.calls))
	}
	for i, c := range stub.calls {
		if c.key != want[i] {
			t.Errorf("call %d key: want %q, got %q", i, want[i], c.key)
		}
	}
}

func TestRateLimit_IPv6Slash64IsThrottledAsOneClient(t *testing.T) {
	repo := memrepo.New()
	h := RateLimit(repo, "login", 3, time.Minute)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	allowed := 0
	for i := 1; i <= 20; i++ {
		req := httptest.NewRequest(http.MethodPost, "/login", nil)
		req.RemoteAddr = fmt.Sprintf("[2001:db8:1:2::%x]:4444", i)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code == http.StatusOK {
			allowed++
		}
	}
	if allowed != 3 {
		t.Fatalf("one /64 got %d requests through a limit of 3", allowed)
	}
}

// The /64 grouping is for the limiter alone: audit rows, sessions, IP binding
// and the org allowlist keep the address the client actually used.
func TestRequestIP_KeepsTheFullIPv6Address(t *testing.T) {
	r := req("[2001:db8:1:2::a]:1000", nil)
	if ip := RequestIP(r); ip == nil || *ip != "2001:db8:1:2::a" {
		t.Fatalf("RequestIP = %v; want 2001:db8:1:2::a", ip)
	}
}
