package memrepo

import (
	"context"
	"testing"
	"time"

	"github.com/yackey-labs/yauth/domain"
	"github.com/yackey-labs/yauth/yautherr"
)

// TestCreateOIDCNonce_DuplicateHashConflicts pins backend parity with pgx's
// ux_yauth_oidc_nonces_nonce_hash UNIQUE constraint. memrepo used to rebind
// the hash index silently, so the two backends disagreed on whether a
// duplicate nonce was recorded.
func TestCreateOIDCNonce_DuplicateHashConflicts(t *testing.T) {
	r := New()
	ctx := context.Background()
	in := domain.NewOIDCNonce{ID: "n1", NonceHash: "hash", AuthorizationCodeID: "c1", CreatedAt: time.Now().UTC()}
	if err := r.CreateOIDCNonce(ctx, in); err != nil {
		t.Fatal(err)
	}
	in.ID, in.AuthorizationCodeID = "n2", "c2"
	if err := r.CreateOIDCNonce(ctx, in); err != yautherr.ErrConflict {
		t.Fatalf("duplicate nonce hash returned %v, want ErrConflict", err)
	}
}
