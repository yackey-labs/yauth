package memrepo

import (
	"context"
	"sort"
	"strings"
	"time"

	"github.com/yackey-labs/yauth/domain"
	"github.com/yackey-labs/yauth/yautherr"
)

// canonicalDomain normalizes a domain string for storage + lookup using the
// same IDNA canonical form as the auth verifier. A write and a read must
// agree, or a verified claim covers nothing (and equivalent spellings can be
// claimed by two organizations).
func canonicalDomain(s string) (string, error) {
	return domain.CanonicalizeDomain(s)
}

// legacyDomain is the pre-canonicalisation stored form. Reads fall back to
// it so a row written before the IDNA write path still resolves; new writes
// are canonical.
func legacyDomain(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}

func (r *Repo) CreateOrganizationDomain(ctx context.Context, input domain.NewOrganizationDomain) (domain.OrganizationDomain, error) {
	_ = ensureCtx(ctx)
	r.mu.Lock()
	defer r.mu.Unlock()

	if _, dup := r.orgDomains[input.ID]; dup {
		return domain.OrganizationDomain{}, yautherr.ErrConflict
	}
	canon, err := canonicalDomain(input.Domain)
	if err != nil {
		return domain.OrganizationDomain{}, yautherr.ErrInvalidRequest
	}
	for _, existing := range r.orgDomains {
		if existing.Domain != canon {
			continue
		}
		if existing.OrganizationID == input.OrganizationID || existing.Status == domain.DomainVerified {
			return domain.OrganizationDomain{}, yautherr.ErrConflict
		}
	}

	now := time.Now().UTC()
	created := input.CreatedAt
	if created.IsZero() {
		created = now
	}
	updated := input.UpdatedAt
	if updated.IsZero() {
		updated = now
	}

	d := &domain.OrganizationDomain{
		ID:                    input.ID,
		OrganizationID:        input.OrganizationID,
		Domain:                canon,
		Status:                input.Status,
		VerificationToken:     input.VerificationToken,
		AutoJoinOnSignup:      input.AutoJoinOnSignup,
		DefaultRoleOnAutoJoin: input.DefaultRoleOnAutoJoin,
		RequireEmailVerified:  input.RequireEmailVerified,
		CreatedAt:             created.UTC(),
		UpdatedAt:             updated.UTC(),
	}
	r.orgDomains[d.ID] = d
	return *cloneOrgDomain(d), nil
}

func (r *Repo) GetOrganizationDomainByID(ctx context.Context, id string) (*domain.OrganizationDomain, error) {
	_ = ensureCtx(ctx)
	r.mu.RLock()
	defer r.mu.RUnlock()
	d, ok := r.orgDomains[id]
	if !ok {
		return nil, yautherr.ErrNotFound
	}
	return cloneOrgDomain(d), nil
}

func (r *Repo) GetOrganizationDomainByDomain(ctx context.Context, domainStr string) (*domain.OrganizationDomain, error) {
	_ = ensureCtx(ctx)
	r.mu.RLock()
	defer r.mu.RUnlock()
	canon, err := canonicalDomain(domainStr)
	if err != nil {
		canon = legacyDomain(domainStr)
	}
	keys := []string{canon}
	if legacy := legacyDomain(domainStr); legacy != canon {
		keys = append(keys, legacy)
	}
	var best *domain.OrganizationDomain
	for _, key := range keys {
		for _, d := range r.orgDomains {
			if d.Domain != key {
				continue
			}
			if best == nil || claimRanksBefore(d, best) {
				best = d
			}
		}
		if best != nil {
			break
		}
	}
	if best == nil {
		return nil, yautherr.ErrNotFound
	}
	return cloneOrgDomain(best), nil
}

// claimRanksBefore orders claims on one domain: the verified claim first,
// then the oldest.
func claimRanksBefore(a, b *domain.OrganizationDomain) bool {
	aVerified, bVerified := a.Status == domain.DomainVerified, b.Status == domain.DomainVerified
	if aVerified != bVerified {
		return aVerified
	}
	if !a.CreatedAt.Equal(b.CreatedAt) {
		return a.CreatedAt.Before(b.CreatedAt)
	}
	return a.ID < b.ID
}

func (r *Repo) ListOrganizationDomainsByOrg(ctx context.Context, organizationID string) ([]*domain.OrganizationDomain, error) {
	_ = ensureCtx(ctx)
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]*domain.OrganizationDomain, 0)
	for _, d := range r.orgDomains {
		if d.OrganizationID == organizationID {
			out = append(out, cloneOrgDomain(d))
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].ID < out[j].ID
		}
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out, nil
}

// ListVerifiedAutoJoinOrganizationDomains is the routing query used by
// the auto-join hook. It returns rows for which domain matches AND
// status == verified AND auto_join_on_signup == true. Only one claim per
// domain can be verified, so this is 0..1 rows.
func (r *Repo) ListVerifiedAutoJoinOrganizationDomains(ctx context.Context, domainStr string) ([]*domain.OrganizationDomain, error) {
	_ = ensureCtx(ctx)
	r.mu.RLock()
	defer r.mu.RUnlock()
	canon, err := canonicalDomain(domainStr)
	if err != nil {
		canon = legacyDomain(domainStr)
	}
	keys := []string{canon}
	if legacy := legacyDomain(domainStr); legacy != canon {
		keys = append(keys, legacy)
	}
	out := make([]*domain.OrganizationDomain, 0)
	for _, d := range r.orgDomains {
		if !containsString(keys, d.Domain) {
			continue
		}
		if d.Status != domain.DomainVerified {
			continue
		}
		if !d.AutoJoinOnSignup {
			continue
		}
		out = append(out, cloneOrgDomain(d))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].ID < out[j].ID
		}
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out, nil
}

func (r *Repo) UpdateOrganizationDomain(ctx context.Context, id string, changes domain.UpdateOrganizationDomain) (domain.OrganizationDomain, error) {
	_ = ensureCtx(ctx)
	r.mu.Lock()
	defer r.mu.Unlock()
	d, ok := r.orgDomains[id]
	if !ok {
		return domain.OrganizationDomain{}, yautherr.ErrNotFound
	}
	if changes.AutoJoinOnSignup != nil {
		d.AutoJoinOnSignup = *changes.AutoJoinOnSignup
	}
	if changes.DefaultRoleOnAutoJoin != nil {
		d.DefaultRoleOnAutoJoin = *changes.DefaultRoleOnAutoJoin
	}
	if changes.RequireEmailVerified != nil {
		d.RequireEmailVerified = *changes.RequireEmailVerified
	}
	if changes.UpdatedAt != nil {
		d.UpdatedAt = changes.UpdatedAt.UTC()
	} else {
		d.UpdatedAt = time.Now().UTC()
	}
	return *cloneOrgDomain(d), nil
}

func (r *Repo) SetOrganizationDomainVerification(ctx context.Context, id string, status domain.DomainStatus, verifiedAt *time.Time, lastCheckedAt time.Time) (domain.OrganizationDomain, error) {
	_ = ensureCtx(ctx)
	r.mu.Lock()
	defer r.mu.Unlock()
	d, ok := r.orgDomains[id]
	if !ok {
		return domain.OrganizationDomain{}, yautherr.ErrNotFound
	}
	if status == domain.DomainVerified {
		for otherID, other := range r.orgDomains {
			if otherID != id && other.Domain == d.Domain && other.Status == domain.DomainVerified {
				return domain.OrganizationDomain{}, yautherr.ErrConflict
			}
		}
	}
	d.Status = status
	d.VerifiedAt = ptrUTC(verifiedAt)
	t := lastCheckedAt.UTC()
	d.LastCheckedAt = &t
	d.UpdatedAt = lastCheckedAt.UTC()
	return *cloneOrgDomain(d), nil
}

func (r *Repo) DeleteOrganizationDomain(ctx context.Context, id string) error {
	_ = ensureCtx(ctx)
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.orgDomains[id]; !ok {
		return nil
	}
	delete(r.orgDomains, id)
	return nil
}

func containsString(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

func cloneOrgDomain(d *domain.OrganizationDomain) *domain.OrganizationDomain {
	if d == nil {
		return nil
	}
	c := *d
	c.VerifiedAt = ptrUTC(d.VerifiedAt)
	c.LastCheckedAt = ptrUTC(d.LastCheckedAt)
	return &c
}
