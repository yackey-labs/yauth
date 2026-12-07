package oauth2server

// OAuth Client ID Metadata Documents (draft-ietf-oauth-client-id-metadata-document-03).
//
// A client whose client_id is an https URL publishes its own metadata at that
// URL. The authorization server fetches the document, checks it, and keeps the
// result in the client's row, so a ban, group gating, consent and the
// stale-client sweep treat it like any registered client.
//
// Only an authenticated /authorize may create a row: every other endpoint is
// reachable anonymously, and letting it fetch a URL it has never seen would
// hand anyone an outbound-request trigger. The token endpoint may refresh a row
// that already exists; everything else reads the store.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"golang.org/x/sync/singleflight"

	"github.com/yackey-labs/yauth/auth/safehttp"
	"github.com/yackey-labs/yauth/domain"
	"github.com/yackey-labs/yauth/plugin"
	"github.com/yackey-labs/yauth/yautherr"
)

// Limits and defaults for metadata documents. The size default is the draft's
// recommended read limit (§10.11).
const (
	defaultMetadataDocumentBytes = 5 * 1024
	maxMetadataDocumentBytes     = 64 * 1024
	maxMetadataDocumentJWKSBytes = 64 * 1024
	defaultMetadataFetchTimeout  = 5 * time.Second
	maxMetadataFetchTimeout      = 30 * time.Second
	defaultMetadataMinCacheTTL   = time.Minute
	defaultMetadataMaxCacheTTL   = 24 * time.Hour
	defaultMetadataCacheTTL      = time.Hour
	defaultMetadataStaleIfError  = 24 * time.Hour
	maxClientIDURLLength         = 2048
	maxClientNameRunes           = 200
	maxConcurrentMetadataFetches = 16
	maxConcurrentKeyFetches      = 4
	metadataFetchUserAgent       = "yauth-oauth2-server"
)

// metadataDocumentUnavailable is the one description every network or HTTP
// failure gets, so the error a caller sees says nothing about what answered,
// or whether anything did.
const metadataDocumentUnavailable = "the client's metadata document could not be retrieved"

// metadataDocumentKeysUnavailable is the one description every failure to
// read a metadata document client's jwks_uri gets, for the same reason.
const metadataDocumentKeysUnavailable = "the client's published keys could not be retrieved"

const (
	clientSourceRegistered          = "registered"
	clientSourceDynamicRegistration = "dynamic_registration"
	clientSourceMetadataDocument    = "metadata_document"
)

// lookupMode says how far a client lookup may go to resolve a metadata
// document client.
type lookupMode int

const (
	// lookupStored reads the store only.
	lookupStored lookupMode = iota
	// lookupRefresh may re-fetch the document of a client that already has a
	// row, when its cache has expired.
	lookupRefresh
	// lookupMayCreate may fetch a document no row exists for yet. Only the
	// authenticated authorization endpoint uses it.
	lookupMayCreate
)

// metadataDocumentError is a metadata document client that cannot be used.
// transient marks a failure that may pass (a timeout, a 5xx); description is
// safe to show the caller.
type metadataDocumentError struct {
	transient   bool
	description string
}

func (e *metadataDocumentError) Error() string { return e.description }

func refuseMetadataDocument(format string, args ...any) *metadataDocumentError {
	return &metadataDocumentError{description: fmt.Sprintf(format, args...)}
}

// errClientIDMismatch marks a document whose client_id is not the URL it was
// fetched from.
var errClientIDMismatch = refuseMetadataDocument("the metadata document's client_id does not match the URL it was fetched from")

// metadataDocumentResolver holds the fetch machinery for one plugin instance.
type metadataDocumentResolver struct {
	http     *http.Client
	inflight singleflight.Group
	slots    chan struct{}
	// keySlots bound jwks_uri fetches apart from slots: key fetches can be
	// started by anonymous token requests, and must not starve the document
	// fetches a signed-in user's /authorize waits on.
	keySlots chan struct{}

	failedMu   sync.Mutex
	failed     map[string]failedRefresh
	failedKeys map[string]time.Time
}

// failedRefresh is a stored client whose last re-fetch failed. Until retryAt
// every lookup answers as that fetch did, so an anonymous caller cannot turn
// each request into an outbound fetch and an audit row, and an outage does
// not hold every request for the fetch timeout.
type failedRefresh struct {
	retryAt time.Time
	err     *metadataDocumentError
}

func (r *metadataDocumentResolver) recentFailure(clientID string, now time.Time) (*metadataDocumentError, bool) {
	r.failedMu.Lock()
	defer r.failedMu.Unlock()
	f, ok := r.failed[clientID]
	if !ok || !now.Before(f.retryAt) {
		return nil, false
	}
	return f.err, true
}

func (r *metadataDocumentResolver) recordFailure(clientID string, err *metadataDocumentError, retryAt time.Time) {
	r.failedMu.Lock()
	defer r.failedMu.Unlock()
	now := time.Now()
	for id, f := range r.failed {
		if !now.Before(f.retryAt) {
			delete(r.failed, id)
		}
	}
	r.failed[clientID] = failedRefresh{retryAt: retryAt, err: err}
}

func (r *metadataDocumentResolver) clearFailure(clientID string) {
	r.failedMu.Lock()
	defer r.failedMu.Unlock()
	delete(r.failed, clientID)
}

// keysRecentlyFailed reports whether a fetch of the jwks_uri uri failed less
// than one retry window ago.
func (r *metadataDocumentResolver) keysRecentlyFailed(uri string, now time.Time) bool {
	r.failedMu.Lock()
	defer r.failedMu.Unlock()
	retryAt, ok := r.failedKeys[uri]
	return ok && now.Before(retryAt)
}

func (r *metadataDocumentResolver) recordKeysFailure(uri string, retryAt time.Time) {
	r.failedMu.Lock()
	defer r.failedMu.Unlock()
	now := time.Now()
	for u, at := range r.failedKeys {
		if !now.Before(at) {
			delete(r.failedKeys, u)
		}
	}
	r.failedKeys[uri] = retryAt
}

func (r *metadataDocumentResolver) clearKeysFailure(uri string) {
	r.failedMu.Lock()
	defer r.failedMu.Unlock()
	delete(r.failedKeys, uri)
}

func newMetadataDocumentResolver(cfg Config) *metadataDocumentResolver {
	var c *http.Client
	if cfg.CIMDHTTPClient != nil {
		copied := *cfg.CIMDHTTPClient
		c = &copied
	} else {
		c = safehttp.Client(cfg.CIMDAllowPrivateNetwork, cfg.CIMDFetchTimeout, 0)
	}
	// Whatever client is configured, the draft's rules hold: no redirects
	// (§6) and no cookies (§11.1).
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	c.Jar = nil
	if c.Timeout <= 0 || c.Timeout > cfg.CIMDFetchTimeout {
		c.Timeout = cfg.CIMDFetchTimeout
	}
	return &metadataDocumentResolver{
		http:       c,
		slots:      make(chan struct{}, maxConcurrentMetadataFetches),
		keySlots:   make(chan struct{}, maxConcurrentKeyFetches),
		failed:     map[string]failedRefresh{},
		failedKeys: map[string]time.Time{},
	}
}

// applyMetadataDocumentDefaults fills in and bounds the CIMD settings.
func applyMetadataDocumentDefaults(cfg *Config) {
	if cfg.CIMDMaxDocumentBytes <= 0 {
		cfg.CIMDMaxDocumentBytes = defaultMetadataDocumentBytes
	}
	cfg.CIMDMaxDocumentBytes = min(cfg.CIMDMaxDocumentBytes, maxMetadataDocumentBytes)
	if cfg.CIMDFetchTimeout <= 0 {
		cfg.CIMDFetchTimeout = defaultMetadataFetchTimeout
	}
	cfg.CIMDFetchTimeout = min(cfg.CIMDFetchTimeout, maxMetadataFetchTimeout)
	if cfg.CIMDMinCacheTTL <= 0 {
		cfg.CIMDMinCacheTTL = defaultMetadataMinCacheTTL
	}
	if cfg.CIMDMaxCacheTTL <= 0 {
		cfg.CIMDMaxCacheTTL = defaultMetadataMaxCacheTTL
	}
	cfg.CIMDMaxCacheTTL = max(cfg.CIMDMaxCacheTTL, cfg.CIMDMinCacheTTL)
	if cfg.CIMDDefaultCacheTTL <= 0 {
		cfg.CIMDDefaultCacheTTL = defaultMetadataCacheTTL
	}
	cfg.CIMDDefaultCacheTTL = min(max(cfg.CIMDDefaultCacheTTL, cfg.CIMDMinCacheTTL), cfg.CIMDMaxCacheTTL)
	switch {
	case cfg.CIMDStaleIfError == 0:
		cfg.CIMDStaleIfError = defaultMetadataStaleIfError
	case cfg.CIMDStaleIfError < 0:
		cfg.CIMDStaleIfError = 0
	}
}

// metadataDocumentsEnabled reports whether https client_ids are resolved as
// metadata documents. Unset means on.
func (p *oauth2Plugin) metadataDocumentsEnabled() bool {
	return p.cfg.CIMDEnabled == nil || *p.cfg.CIMDEnabled
}

// looksLikeMetadataDocumentURL is the detection rule: a client_id that starts
// with https:// names a document. A client_id that starts http:// does too, but
// only for a development server that allows private networks; it is refused by
// validateClientIDURL unless it is loopback.
func (p *oauth2Plugin) looksLikeMetadataDocumentURL(clientID string) bool {
	if strings.HasPrefix(clientID, "https://") {
		return true
	}
	return p.cfg.CIMDAllowPrivateNetwork && strings.HasPrefix(clientID, "http://")
}

// lookupClient resolves clientID for an endpoint. A registered client is read
// from the store. A metadata document client is read from the store and, as
// mode allows, fetched or re-fetched. It returns yautherr.ErrNotFound for an
// unknown client and *metadataDocumentError for a document client that cannot
// be used.
func (p *oauth2Plugin) lookupClient(ctx context.Context, host plugin.PluginHost, clientID string, mode lookupMode, actorUserID string) (*domain.OAuth2Client, error) {
	stored, err := host.Repo().GetOAuth2ClientByClientID(ctx, clientID)
	switch {
	case err == nil && !stored.ClientIDMetadataDocument:
		return stored, nil
	case err != nil && !errors.Is(err, yautherr.ErrNotFound):
		return nil, err
	}
	if !p.looksLikeMetadataDocumentURL(clientID) || !p.metadataDocumentsEnabled() {
		return nil, yautherr.ErrNotFound
	}
	if verr := p.validateClientIDURL(clientID); verr != nil {
		return nil, verr
	}
	now := time.Now().UTC()
	if stored != nil {
		fresh := stored.MetadataExpiresAt != nil && now.Before(*stored.MetadataExpiresAt)
		// A banned client is refused by every caller; fetching its document
		// again would only spend egress on it.
		if mode == lookupStored || fresh || stored.BannedAt != nil {
			return stored, nil
		}
		if mde, ok := p.cimd.recentFailure(clientID, now); ok {
			return p.answerFailedRefresh(stored, mde, now)
		}
	} else if mode != lookupMayCreate {
		return nil, yautherr.ErrNotFound
	}

	v, err, _ := p.cimd.inflight.Do(clientID, func() (any, error) {
		return p.refreshMetadataDocumentClient(ctx, host, clientID, stored, actorUserID)
	})
	if err != nil {
		return nil, err
	}
	return v.(*domain.OAuth2Client), nil
}

// refreshMetadataDocumentClient fetches the document for clientID and writes
// the result. stored is the existing row, or nil.
func (p *oauth2Plugin) refreshMetadataDocumentClient(ctx context.Context, host plugin.PluginHost, clientID string, stored *domain.OAuth2Client, actorUserID string) (*domain.OAuth2Client, error) {
	// The fetch is shared by every caller waiting on this URL, so one caller
	// giving up must not cancel it for the rest.
	fetchCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), p.cfg.CIMDFetchTimeout)
	defer cancel()

	doc, ferr := p.fetchMetadataDocument(fetchCtx, host, clientID)
	ctx = context.WithoutCancel(ctx)
	now := time.Now().UTC()
	if ferr != nil {
		var mde *metadataDocumentError
		if !errors.As(ferr, &mde) {
			mde = &metadataDocumentError{transient: true, description: metadataDocumentUnavailable}
		}
		if stored != nil {
			p.cimd.recordFailure(clientID, mde, now.Add(p.cfg.CIMDMinCacheTTL))
		}
		if mde.transient && p.withinStaleIfError(stored, now) {
			return stored, nil
		}
		if stored != nil && errors.Is(ferr, errClientIDMismatch) {
			revoked, _ := host.Repo().RevokeClientRefreshTokens(ctx, clientID)
			consents := p.deleteClientConsents(ctx, host, clientID)
			p.auditMetadataDocument(ctx, host, "oauth2.client.metadata_document.client_id_mismatch", clientID, actorUserID, map[string]any{
				"refresh_tokens_revoked": revoked,
				"consents_deleted":       consents,
			})
		} else if !mde.transient {
			p.auditMetadataDocument(ctx, host, "oauth2.client.metadata_document.rejected", clientID, actorUserID, map[string]any{
				"reason": mde.description,
			})
		}
		return nil, mde
	}

	p.cimd.clearFailure(clientID)
	doc.ID = uuid.NewString()
	doc.CreatedAt = now
	doc.FetchedAt = now
	saved, err := host.Repo().UpsertMetadataDocumentClient(ctx, doc.MetadataDocumentClient)
	if err != nil {
		if errors.Is(err, yautherr.ErrConflict) {
			return nil, refuseMetadataDocument("client_id is already registered")
		}
		return nil, err
	}
	switch {
	case stored == nil && saved.ID == doc.ID:
		// saved.ID is ours only when this upsert created the row; another
		// request or server instance may have created it since the lookup.
		p.auditMetadataDocument(ctx, host, "oauth2.client.registered", clientID, actorUserID, map[string]any{
			"source":        "client_id_metadata_document",
			"client_name":   derefString(saved.ClientName),
			"redirect_uris": decodeScopes(saved.RedirectURIs),
		})
	case stored != nil && documentChanged(stored, saved):
		extra := map[string]any{
			"client_name":   derefString(saved.ClientName),
			"redirect_uris": decodeScopes(saved.RedirectURIs),
		}
		if authorizationDocumentChanged(stored, saved) {
			// A consent row is keyed on (user, client), not on the redirect
			// target the user approved. If the document owner republishes
			// redirect_uris/scopes/grants, an existing consent must not
			// authorize a code to a URI the user never saw.
			consents := p.deleteClientConsents(ctx, host, clientID)
			revoked, _ := host.Repo().RevokeClientRefreshTokens(ctx, clientID)
			extra["consents_deleted"] = consents
			extra["refresh_tokens_revoked"] = revoked
		}
		p.auditMetadataDocument(ctx, host, "oauth2.client.metadata_document.changed", clientID, actorUserID, extra)
	}
	return saved, nil
}

// withinStaleIfError reports whether stored may still answer while its host is
// failing. The window runs from the document's last expiry, which a failed
// fetch does not move.
func (p *oauth2Plugin) withinStaleIfError(stored *domain.OAuth2Client, now time.Time) bool {
	return stored != nil && stored.MetadataExpiresAt != nil &&
		now.Before(stored.MetadataExpiresAt.Add(p.cfg.CIMDStaleIfError))
}

// answerFailedRefresh answers a lookup that falls inside a failed re-fetch's
// retry window as the failed fetch was answered.
func (p *oauth2Plugin) answerFailedRefresh(stored *domain.OAuth2Client, mde *metadataDocumentError, now time.Time) (*domain.OAuth2Client, error) {
	if mde.transient && p.withinStaleIfError(stored, now) {
		return stored, nil
	}
	return nil, mde
}

// fetchedDocument is a validated document, ready to store.
type fetchedDocument struct {
	domain.MetadataDocumentClient
}

// fetchMetadataDocument GETs clientID and validates what comes back. Every
// HTTP-level failure returns a transient or terminal *metadataDocumentError
// with the fixed description; a document that arrives but breaks the rules
// returns a terminal error that names the rule.
func (p *oauth2Plugin) fetchMetadataDocument(ctx context.Context, host plugin.PluginHost, clientID string) (*fetchedDocument, error) {
	select {
	case p.cimd.slots <- struct{}{}:
		defer func() { <-p.cimd.slots }()
	case <-ctx.Done():
		return nil, &metadataDocumentError{transient: true, description: metadataDocumentUnavailable}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, clientID, nil)
	if err != nil {
		return nil, refuseMetadataDocument("client_id is not a valid URL")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", metadataFetchUserAgent)
	resp, err := p.cimd.http.Do(req)
	if err != nil {
		host.Logger().Debug("oauth2server: metadata document fetch failed", "client_id", clientID, "error", err)
		return nil, &metadataDocumentError{transient: true, description: metadataDocumentUnavailable}
	}
	defer func() { _ = resp.Body.Close() }()

	switch {
	case resp.StatusCode == http.StatusOK:
	case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
		return nil, &metadataDocumentError{transient: true, description: metadataDocumentUnavailable}
	default:
		// §4: only 200 is a document; redirects are not followed (§6).
		return nil, &metadataDocumentError{description: metadataDocumentUnavailable}
	}
	if !isJSONMediaType(resp.Header.Get("Content-Type")) {
		return nil, refuseMetadataDocument("the metadata document is not served as JSON")
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, p.cfg.CIMDMaxDocumentBytes+1))
	if err != nil {
		return nil, &metadataDocumentError{transient: true, description: metadataDocumentUnavailable}
	}
	if int64(len(body)) > p.cfg.CIMDMaxDocumentBytes {
		return nil, refuseMetadataDocument("the metadata document is larger than %d bytes", p.cfg.CIMDMaxDocumentBytes)
	}

	doc, err := p.parseMetadataDocument(body, clientID, host.JWTSigner() != nil)
	if err != nil {
		return nil, err
	}
	doc.ExpiresAt = time.Now().UTC().Add(p.metadataCacheTTL(resp.Header))
	return doc, nil
}

// fetchMetadataDocumentJWKS reads the key set at a metadata document client's
// jwks_uri with the document fetcher: the same dial guard, no redirects, no
// cookies, the fetch timeout and a size cap. Every failure returns the same
// error, so a caller learns nothing about what answered.
//
// Anonymous token requests reach this, so simultaneous requests for one uri
// share a fetch, and after a failure of the uri itself it is not fetched
// again for one minimum cache lifetime. Waiting for a free key fetch slot is
// not the uri's failure, so it is never remembered against the uri. The
// shared fetch caches what it learns itself, so it is kept even when every
// request that wanted it has given up. A caller can wait up to twice the
// fetch timeout: once for a slot, once for the fetch.
func (p *oauth2Plugin) fetchMetadataDocumentJWKS(ctx context.Context, uri string) ([]any, error) {
	unavailable := errors.New(metadataDocumentKeysUnavailable)
	if safehttp.ValidateDestinationURL(uri, false) != nil || !strings.HasPrefix(uri, "https://") {
		return nil, unavailable
	}
	if p.cimd.keysRecentlyFailed(uri, time.Now()) {
		return nil, unavailable
	}
	shared := p.cimd.inflight.DoChan("jwks "+uri, func() (any, error) {
		keys, err := p.getMetadataDocumentJWKSRecovered(context.WithoutCancel(ctx), uri)
		switch {
		case errors.Is(err, errNoKeyFetchSlot):
			return nil, err
		case err != nil:
			p.cimd.recordKeysFailure(uri, time.Now().Add(p.cfg.CIMDMinCacheTTL))
			return nil, err
		}
		p.cimd.clearKeysFailure(uri)
		p.cacheJWKS(metadataDocumentJWKSCacheKey(uri), keys)
		return keys, nil
	})
	select {
	case res := <-shared:
		if res.Err != nil {
			return nil, unavailable
		}
		return res.Val.([]any), nil
	case <-ctx.Done():
		return nil, unavailable
	}
}

// errNoKeyFetchSlot is a key fetch that never started because every key fetch
// slot stayed busy for one fetch timeout.
var errNoKeyFetchSlot = errors.New("no key fetch slot came free")

// errKeysUnreadable is any failure of the jwks_uri itself.
var errKeysUnreadable = errors.New("the jwks_uri did not serve a usable key set")

// getMetadataDocumentJWKSRecovered turns a panic while reading the key set,
// which the jwks_uri's host chooses, into errKeysUnreadable. The shared fetch
// runs on its own goroutine, where a panic would crash the server.
func (p *oauth2Plugin) getMetadataDocumentJWKSRecovered(ctx context.Context, uri string) (keys []any, err error) {
	defer func() {
		if recover() != nil {
			keys, err = nil, errKeysUnreadable
		}
	}()
	return p.getMetadataDocumentJWKS(ctx, uri)
}

// getMetadataDocumentJWKS waits up to one fetch timeout for a key fetch slot,
// then gives the fetch a whole fetch timeout of its own, so time spent queued
// behind other clients' fetches never cuts this one short.
func (p *oauth2Plugin) getMetadataDocumentJWKS(ctx context.Context, uri string) ([]any, error) {
	wait := time.NewTimer(p.cfg.CIMDFetchTimeout)
	defer wait.Stop()
	select {
	case p.cimd.keySlots <- struct{}{}:
		defer func() { <-p.cimd.keySlots }()
	case <-wait.C:
		return nil, errNoKeyFetchSlot
	}
	ctx, cancel := context.WithTimeout(ctx, p.cfg.CIMDFetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, uri, nil)
	if err != nil {
		return nil, errKeysUnreadable
	}
	req.Header.Set("Accept", "application/jwk-set+json, application/json")
	req.Header.Set("User-Agent", metadataFetchUserAgent)
	resp, err := p.cimd.http.Do(req)
	if err != nil {
		return nil, errKeysUnreadable
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, errKeysUnreadable
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxMetadataDocumentJWKSBytes+1))
	if err != nil || len(body) > maxMetadataDocumentJWKSBytes {
		return nil, errKeysUnreadable
	}
	if publicJWKSReason(body) != "" {
		return nil, errKeysUnreadable
	}
	keys, err := parseJWKS(body)
	if err != nil || len(keys) == 0 {
		return nil, errKeysUnreadable
	}
	return keys, nil
}

func isJSONMediaType(contentType string) bool {
	mt, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		return false
	}
	return mt == "application/json" || (strings.HasPrefix(mt, "application/") && strings.HasSuffix(mt, "+json"))
}

// metadataCacheTTL reads how long a document may be used before it is fetched
// again (§6.2): Cache-Control max-age less Age, no-store and no-cache meaning
// as little as allowed, clamped to the configured bounds. Expires is ignored.
func (p *oauth2Plugin) metadataCacheTTL(h http.Header) time.Duration {
	ttl := p.cfg.CIMDDefaultCacheTTL
	for _, directive := range strings.Split(strings.Join(h.Values("Cache-Control"), ","), ",") {
		name, value, _ := strings.Cut(strings.TrimSpace(directive), "=")
		switch strings.ToLower(name) {
		case "no-store", "no-cache":
			return p.cfg.CIMDMinCacheTTL
		case "max-age":
			secs, err := strconv.ParseInt(strings.Trim(value, `"`), 10, 64)
			if err != nil || secs < 0 {
				continue
			}
			age, _ := strconv.ParseInt(h.Get("Age"), 10, 64)
			ttl = time.Duration(max(secs-max(age, 0), 0)) * time.Second
		}
	}
	return min(max(ttl, p.cfg.CIMDMinCacheTTL), p.cfg.CIMDMaxCacheTTL)
}

// validateClientIDURL applies the draft's form rules for a client identifier
// URL (§3) and the deployment's host policy, before anything is fetched. The
// URL is checked as the exact string the client sent; nothing is normalized.
func (p *oauth2Plugin) validateClientIDURL(raw string) *metadataDocumentError {
	if len(raw) > maxClientIDURLLength {
		return refuseMetadataDocument("client_id is longer than %d characters", maxClientIDURLLength)
	}
	for _, r := range raw {
		if r <= ' ' || r >= 0x7f || r == '\\' {
			return refuseMetadataDocument("client_id contains a character a URL cannot hold; an internationalized host goes in its xn-- form")
		}
	}
	if strings.ContainsAny(raw, "#") {
		return refuseMetadataDocument("client_id must not have a fragment")
	}
	if strings.ContainsAny(raw, "?") {
		return refuseMetadataDocument("client_id must not have a query")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Opaque != "" {
		return refuseMetadataDocument("client_id is not a valid URL")
	}
	if u.User != nil {
		return refuseMetadataDocument("client_id must not carry user information")
	}
	// The consent screen shows this host as the client's publisher (§10.6).
	// A percent-encoded host decodes to characters other than the ones the
	// user reads, and a zone only means something on this server's own links.
	if strings.ContainsRune(u.Host, '%') || !isASCII(u.Host) {
		return refuseMetadataDocument("client_id's host must be plain ASCII, with no percent-encoding or IPv6 zone")
	}
	path := u.EscapedPath()
	if path == "" || path == "/" {
		return refuseMetadataDocument("client_id must have a path other than /")
	}
	for _, segment := range strings.Split(path, "/") {
		decoded, err := url.PathUnescape(segment)
		if err != nil {
			return refuseMetadataDocument("client_id has a malformed path")
		}
		if decoded == "." || decoded == ".." {
			return refuseMetadataDocument("client_id must not have . or .. path segments")
		}
	}
	if p.isOwnIssuer(raw) {
		return refuseMetadataDocument("client_id must not be this server's issuer")
	}

	hostname := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if hostname == "" {
		return refuseMetadataDocument("client_id has no host")
	}
	loopback := hostname == "localhost" || strings.HasSuffix(hostname, ".localhost")
	if ip := net.ParseIP(hostname); ip != nil {
		if safehttp.IsAlwaysDeniedIP(hostname) || (!p.cfg.CIMDAllowPrivateNetwork && safehttp.IsPrivateIP(hostname)) {
			return refuseMetadataDocument("client_id must not name a private, loopback or special-use address")
		}
		loopback = ip.IsLoopback()
	} else if loopback && !p.cfg.CIMDAllowPrivateNetwork {
		return refuseMetadataDocument("client_id must not name a private, loopback or special-use address")
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !p.cfg.CIMDAllowPrivateNetwork || !loopback {
			return refuseMetadataDocument("client_id must use https")
		}
	default:
		return refuseMetadataDocument("client_id must use https")
	}

	if hostMatchesAny(hostname, p.cfg.CIMDDeniedHosts) {
		return refuseMetadataDocument("clients from %s are not allowed on this server", hostname)
	}
	if len(p.cfg.CIMDAllowedHosts) > 0 && !hostMatchesAny(hostname, p.cfg.CIMDAllowedHosts) {
		return refuseMetadataDocument("clients from %s are not allowed on this server", hostname)
	}
	return nil
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// isOwnIssuer reports whether raw is this server's issuer or issuer base (§10.1).
func (p *oauth2Plugin) isOwnIssuer(raw string) bool {
	trimmed := strings.TrimRight(raw, "/")
	issuer := strings.TrimRight(p.cfg.Issuer, "/")
	return trimmed == issuer || trimmed == issuer+strings.TrimRight(p.cfg.BasePath, "/")
}

// hostMatchesAny reports whether host matches a pattern: an exact host name,
// or "*.example.com" for any name under example.com (not example.com itself).
// Patterns are compared without case.
func hostMatchesAny(host string, patterns []string) bool {
	for _, pattern := range patterns {
		pattern = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(pattern), "."))
		if suffix, ok := strings.CutPrefix(pattern, "*."); ok {
			if suffix != "" && strings.HasSuffix(host, "."+suffix) {
				return true
			}
			continue
		}
		if pattern != "" && host == pattern {
			return true
		}
	}
	return false
}

// metadataDocument is the subset of RFC 7591 client metadata a Client ID
// Metadata Document may carry that this server reads.
type metadataDocument struct {
	ClientID                          string          `json:"client_id"`
	ClientName                        string          `json:"client_name"`
	ClientURI                         string          `json:"client_uri"`
	RedirectURIs                      []string        `json:"redirect_uris"`
	GrantTypes                        []string        `json:"grant_types"`
	ResponseTypes                     []string        `json:"response_types"`
	Scope                             string          `json:"scope"`
	TokenEndpointAuthMethod           string          `json:"token_endpoint_auth_method"`
	TokenEndpointAuthMethodsSupported []string        `json:"token_endpoint_auth_methods_supported"`
	JWKSURI                           string          `json:"jwks_uri"`
	JWKS                              json.RawMessage `json:"jwks"`
}

// metadataDocumentMembers are the member names this server reads or refuses.
var metadataDocumentMembers = []string{
	"client_id", "client_name", "client_uri", "redirect_uris", "grant_types", "response_types", "scope",
	"token_endpoint_auth_method", "token_endpoint_auth_methods_supported", "jwks_uri", "jwks",
	"client_secret", "client_secret_expires_at",
}

// sharedSecretAuthMethods are the token endpoint auth methods a metadata
// document must never name (§4.1, §5): there is no way to give a client a
// secret it publishes to the world.
var sharedSecretAuthMethods = []string{"client_secret_post", "client_secret_basic", "client_secret_jwt"}

// privateJWKMembers are the JWK members that hold private or symmetric key
// material (RFC 7518 §6).
var privateJWKMembers = []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k"}

// parseMetadataDocument validates a fetched document against the URL it came
// from (§4, §5, §6) and returns what to store.
func (p *oauth2Plugin) parseMetadataDocument(body []byte, clientID string, privateKeyJWTSupported bool) (*fetchedDocument, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(body, &fields); err != nil {
		return nil, refuseMetadataDocument("the metadata document is not a JSON object")
	}
	// encoding/json matches member names without case, so "CLIENT_ID" would
	// fill client_id and "Client_Secret" would slip past the check below.
	// JSON member names are case-sensitive; a near-miss is refused.
	for key := range fields {
		for _, member := range metadataDocumentMembers {
			if key != member && strings.EqualFold(key, member) {
				return nil, refuseMetadataDocument("the metadata document's member %q must be spelled %q", key, member)
			}
		}
	}
	var doc metadataDocument
	dec := json.NewDecoder(bytes.NewReader(body))
	if err := dec.Decode(&doc); err != nil {
		return nil, refuseMetadataDocument("the metadata document has a field of the wrong type")
	}
	// §4: compared as strings, byte for byte. A document that names another
	// URL could otherwise speak for a client it does not belong to.
	if doc.ClientID != clientID {
		return nil, errClientIDMismatch
	}
	for _, forbidden := range []string{"client_secret", "client_secret_expires_at"} {
		if _, ok := fields[forbidden]; ok {
			return nil, refuseMetadataDocument("the metadata document must not contain %s", forbidden)
		}
	}

	name := cleanClientName(doc.ClientName)
	if name == "" {
		return nil, refuseMetadataDocument("the metadata document must have a client_name")
	}

	if len(doc.RedirectURIs) == 0 {
		return nil, refuseMetadataDocument("the metadata document must list redirect_uris")
	}
	checked := slices.Clone(doc.RedirectURIs)
	if reason := redirectURIsReason(checked); reason != "" {
		return nil, refuseMetadataDocument("%s", reason)
	}
	for i, uri := range doc.RedirectURIs {
		// redirectURIsReason trims what it checks; a document is compared
		// exactly, so any trimming means the entry was not a clean URI.
		if checked[i] != uri || strings.Contains(uri, "#") {
			return nil, refuseMetadataDocument("redirect_uris must be absolute URIs without whitespace or a fragment")
		}
	}

	grants := doc.GrantTypes
	if len(grants) == 0 {
		grants = []string{grantTypeAuthorizationCode}
	}
	var usable []string
	for _, g := range grants {
		if (g == grantTypeAuthorizationCode || g == grantTypeRefreshToken) && !slices.Contains(usable, g) {
			usable = append(usable, g)
		}
	}
	if !slices.Contains(usable, grantTypeAuthorizationCode) {
		return nil, refuseMetadataDocument("the metadata document has no grant type this server allows for it (authorization_code)")
	}
	responseTypes := doc.ResponseTypes
	if len(responseTypes) == 0 {
		responseTypes = []string{"code"}
	}
	if !slices.Contains(responseTypes, "code") {
		return nil, refuseMetadataDocument("the metadata document must allow response_type code")
	}

	method, err := selectMetadataDocumentAuthMethod(doc, privateKeyJWTSupported)
	if err != nil {
		return nil, err
	}
	out := &fetchedDocument{domain.MetadataDocumentClient{
		ClientID:                clientID,
		ClientName:              &name,
		RedirectURIs:            rawJSON(doc.RedirectURIs),
		GrantTypes:              rawJSON(usable),
		Scopes:                  scopesJSON(splitScopes(doc.Scope)),
		IsPublic:                method == "none",
		TokenEndpointAuthMethod: &method,
	}}

	_, hasJWKS := fields["jwks"]
	if hasJWKS && doc.JWKSURI != "" {
		return nil, refuseMetadataDocument("the metadata document must not contain both jwks and jwks_uri")
	}
	if hasJWKS {
		if reason := publicJWKSReason(doc.JWKS); reason != "" {
			return nil, refuseMetadataDocument("%s", reason)
		}
		if method == "private_key_jwt" {
			jwks := string(doc.JWKS)
			out.JWKS = &jwks
		}
	}
	if doc.JWKSURI != "" {
		u, err := url.Parse(doc.JWKSURI)
		if err != nil || u.Scheme != "https" || u.Host == "" || safehttp.ValidateDestinationURL(doc.JWKSURI, false) != nil {
			return nil, refuseMetadataDocument("jwks_uri must be a public https URL")
		}
		if method == "private_key_jwt" {
			out.JWKSURI = &doc.JWKSURI
		}
	}
	if method == "private_key_jwt" && out.JWKS == nil && out.JWKSURI == nil {
		return nil, refuseMetadataDocument("a private_key_jwt client must publish jwks or jwks_uri")
	}
	if doc.ClientURI != "" && absoluteURLReason("client_uri", doc.ClientURI) == "" {
		out.ClientURI = &doc.ClientURI
	}
	return out, nil
}

// selectMetadataDocumentAuthMethod picks the token endpoint auth method (§5).
// The document's list is read first, then the singular field; with neither,
// the client is public ("none"), never RFC 7591's client_secret_basic default.
// Any shared-secret method refuses the document.
func selectMetadataDocumentAuthMethod(doc metadataDocument, privateKeyJWTSupported bool) (string, error) {
	declared := doc.TokenEndpointAuthMethodsSupported
	if doc.TokenEndpointAuthMethod != "" {
		if len(declared) > 0 && !slices.Contains(declared, doc.TokenEndpointAuthMethod) {
			return "", refuseMetadataDocument("token_endpoint_auth_method must be one of token_endpoint_auth_methods_supported")
		}
		if len(declared) == 0 {
			declared = []string{doc.TokenEndpointAuthMethod}
		}
	}
	if len(declared) == 0 {
		return "none", nil
	}
	for _, m := range declared {
		if slices.Contains(sharedSecretAuthMethods, m) {
			return "", refuseMetadataDocument("the metadata document must not use the shared-secret auth method %s", m)
		}
	}
	if privateKeyJWTSupported && slices.Contains(declared, "private_key_jwt") {
		return "private_key_jwt", nil
	}
	if slices.Contains(declared, "none") {
		return "none", nil
	}
	return "", refuseMetadataDocument("the metadata document names no token endpoint auth method this server supports")
}

// publicJWKSReason checks an inline JWK Set: it must parse, and no key may
// carry private or symmetric key material (§4.1).
func publicJWKSReason(raw json.RawMessage) string {
	var set struct {
		Keys []map[string]json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(raw, &set); err != nil || len(set.Keys) == 0 {
		return "jwks must be a JWK Set with at least one key"
	}
	for _, key := range set.Keys {
		for _, member := range privateJWKMembers {
			if _, ok := key[member]; ok {
				return "the metadata document must not contain private key material"
			}
		}
	}
	if _, err := jwk.Parse(raw); err != nil {
		return "jwks must be a JWK Set with at least one key"
	}
	return ""
}

// cleanClientName drops control and format characters, trims space and caps
// the length, so a document cannot lay out the consent screen.
func cleanClientName(name string) string {
	var b strings.Builder
	for _, r := range name {
		if r == utf8.RuneError || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			continue
		}
		b.WriteRune(r)
	}
	cleaned := strings.TrimSpace(b.String())
	if utf8.RuneCountInString(cleaned) > maxClientNameRunes {
		cleaned = strings.TrimSpace(string([]rune(cleaned)[:maxClientNameRunes]))
	}
	return cleaned
}

// documentChanged reports whether a refresh changed what a user consented to
// or what the client may do.
func documentChanged(before, after *domain.OAuth2Client) bool {
	return derefString(before.ClientName) != derefString(after.ClientName) ||
		authorizationDocumentChanged(before, after)
}

// authorizationDocumentChanged reports whether a metadata-document change
// affects what a user's existing consent authorizes. A display-name change
// does not; redirect_uri, scope, grant, auth-method or key changes do.
func authorizationDocumentChanged(before, after *domain.OAuth2Client) bool {
	return !slices.Equal(decodeScopes(before.RedirectURIs), decodeScopes(after.RedirectURIs)) ||
		!slices.Equal(decodeScopes(before.GrantTypes), decodeScopes(after.GrantTypes)) ||
		!slices.Equal(decodeScopes(before.Scopes), decodeScopes(after.Scopes)) ||
		derefString(before.TokenEndpointAuthMethod) != derefString(after.TokenEndpointAuthMethod) ||
		derefString(before.JWKSURI) != derefString(after.JWKSURI) ||
		derefString(before.JWKS) != derefString(after.JWKS)
}

// deleteClientConsents invokes the repository's optional consent-invalidation
// method (implemented by memrepo, pgxrepo and the redisrepo decorator). A
// repository that does not support it is logged, not silently treated as
// "nothing to delete": the stale consent would otherwise authorise a code to
// a URI the user never saw.
func (p *oauth2Plugin) deleteClientConsents(ctx context.Context, host plugin.PluginHost, clientID string) int64 {
	d, ok := host.Repo().(interface {
		DeleteConsentsByClientID(context.Context, string) (int64, error)
	})
	if !ok {
		host.Logger().Warn("oauth2: repository does not support DeleteConsentsByClientID; stale consent may survive a metadata-document change",
			"client_id", clientID)
		return 0
	}
	n, err := d.DeleteConsentsByClientID(ctx, clientID)
	if err != nil {
		host.Logger().Warn("oauth2: failed to delete consents after metadata-document change",
			"client_id", clientID, "error", err)
	}
	return n
}

// auditMetadataDocument records a metadata document event through the host's
// audit recorders.
func (p *oauth2Plugin) auditMetadataDocument(ctx context.Context, host plugin.PluginHost, eventType, clientID, actorUserID string, extra map[string]any) {
	meta := map[string]any{"client_id": clientID}
	for k, v := range extra {
		meta[k] = v
	}
	raw, _ := json.Marshal(meta)
	row := domain.NewAuditLog{
		ID:        uuid.NewString(),
		EventType: eventType,
		Metadata:  raw,
		CreatedAt: time.Now().UTC(),
	}
	if actorUserID != "" {
		row.UserID = &actorUserID
	}
	_ = plugin.WriteAudit(ctx, host, row)
}

// clientSource names how a client came to exist, for the consent payload and
// the admin API. A metadata document client is also marked dynamically
// registered (so the stale-client sweep reclaims it), so that is asked first.
func clientSource(c *domain.OAuth2Client) string {
	switch {
	case c.ClientIDMetadataDocument:
		return clientSourceMetadataDocument
	case c.DynamicallyRegistered:
		return clientSourceDynamicRegistration
	default:
		return clientSourceRegistered
	}
}

// clientIDHost is the host a metadata document client is published from,
// which the consent screen shows (§10.6).
func clientIDHost(clientID string) string {
	u, err := url.Parse(clientID)
	if err != nil {
		return ""
	}
	return u.Host
}

// loopbackRedirectMatches reports whether candidate is registered differing
// only in port, on a loopback host (§4.2, RFC 8252 §7.3): native apps bind an
// ephemeral port.
func loopbackRedirectMatches(registered, candidate string) bool {
	r, err := url.Parse(registered)
	if err != nil || r.Scheme != "http" || !isLoopbackHost(r.Hostname()) {
		return false
	}
	c, err := url.Parse(candidate)
	if err != nil || strings.Contains(candidate, "#") {
		return false
	}
	return c.Scheme == r.Scheme && c.Hostname() == r.Hostname() &&
		c.EscapedPath() == r.EscapedPath() && c.RawQuery == r.RawQuery && c.User == nil
}
