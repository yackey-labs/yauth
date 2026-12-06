package bearer

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/yackey-labs/yauth/domain"
)

func TestResolver_RelyingPartyAccessTokenIssuedBeforeAClaimIsRefused(t *testing.T) {
	fr := newFakeRepo()
	now := time.Now().UTC()
	const uid = "22222222-2222-2222-2222-222222222222"
	if _, err := fr.CreateUser(context.Background(), domain.NewUser{
		ID: uid, Email: "u@example.test", Role: "user", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	signer := newTestSigner(t)
	host := newFakeHost(fr, []byte("hs256-secret-secret-secret-secret"))
	host.signer = signer
	res := newResolver(host, Config{JWTSecret: host.JWTSecret(), AccessTTL: time.Minute, Issuer: "yauth-test"})

	resolve := func(iat time.Time) error {
		token, err := signer.Sign(map[string]any{
			"iss": "https://idp.test", "sub": uid, "aud": "some-client",
			"iat": iat.Unix(), "exp": now.Add(time.Minute).Unix(), "token_use": "access",
		})
		if err != nil {
			t.Fatalf("sign: %v", err)
		}
		r := httptest.NewRequest(http.MethodGet, "/userinfo", nil)
		r.Header.Set("Authorization", "Bearer "+token)
		_, _, err = res.Resolve(r)
		return err
	}

	claimedAt := now.Add(-10 * time.Second)
	u := fr.users[uid]
	u.ClaimedAt = &claimedAt
	fr.users[uid] = u

	if err := resolve(claimedAt.Add(-time.Second)); err == nil {
		t.Fatal("a relying party's token issued before the claim must not resolve")
	}
	if err := resolve(claimedAt.Add(2 * time.Second)); err != nil {
		t.Fatalf("a token issued after the claim must resolve; got %v", err)
	}
}
