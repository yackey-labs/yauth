package mfa

import (
	"context"
	"crypto/rand"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/pquerna/otp/totp"

	"github.com/yackey-labs/yauth/domain"
	"github.com/yackey-labs/yauth/repo/memrepo"
)

// readBarrierRepo holds every GetTOTPByUserID until all of the expected
// readers have read, so each verification sees the same last_used_step
// before any of them records the step — the interleaving a Postgres round
// trip produces under real concurrency.
type readBarrierRepo struct {
	*memrepo.Repo
	readers *sync.WaitGroup
}

func (r readBarrierRepo) GetTOTPByUserID(ctx context.Context, userID string, verified *bool) (*domain.TOTPSecret, error) {
	row, err := r.Repo.GetTOTPByUserID(ctx, userID, verified)
	r.readers.Done()
	r.readers.Wait()
	return row, err
}

func TestVerifyCode_SameTOTPCodeVerifiedConcurrentlySucceedsOnce(t *testing.T) {
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatal(err)
	}
	p := &mfaPlugin{cfg: Config{EncryptionKey: key}}
	r := memrepo.New()
	ctx := context.Background()
	now := time.Now().UTC()
	uid := uuid.NewString()
	if _, err := r.CreateUser(ctx, domain.NewUser{ID: uid, Email: "racer@example.com", Role: "user", CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	k, err := totp.Generate(totp.GenerateOpts{Issuer: "yauth", AccountName: "racer"})
	if err != nil {
		t.Fatal(err)
	}
	enc, err := encryptSecret(key, k.Secret())
	if err != nil {
		t.Fatal(err)
	}
	if err := r.CreateTOTP(ctx, domain.NewTOTPSecret{ID: uuid.NewString(), UserID: uid, EncryptedSecret: enc, Verified: true, CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	code, err := totp.GenerateCode(k.Secret(), now)
	if err != nil {
		t.Fatal(err)
	}

	const verifiers = 2
	var readers sync.WaitGroup
	readers.Add(verifiers)
	racing := readBarrierRepo{Repo: r, readers: &readers}

	var accepted, failed atomic.Int32
	var wg sync.WaitGroup
	for range verifiers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ok, err := p.verifyCode(ctx, racing, nil, uid, code)
			switch {
			case err != nil:
				failed.Add(1)
			case ok:
				accepted.Add(1)
			}
		}()
	}
	wg.Wait()

	if got := accepted.Load(); got != 1 {
		t.Fatalf("one TOTP code was accepted %d times by concurrent verifications; want exactly 1", got)
	}
	if got := failed.Load(); got != 0 {
		t.Fatalf("the verification that lost the race errored instead of being refused like a wrong code (%d errors)", got)
	}
}
