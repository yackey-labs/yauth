package conformance

// Clients whose client_id is a Client ID Metadata Document URL. The row is the
// cache of the last valid document: refreshing it rewrites what the document
// says and nothing an administrator decided.

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/yackey-labs/yauth/domain"
	"github.com/yackey-labs/yauth/repo"
	"github.com/yackey-labs/yauth/yautherr"
)

var metadataDocumentClientCases = []testCase{
	{name: "upsert_creates_a_document_client", fn: testUpsertCreatesADocumentClient},
	{name: "refresh_keeps_ban_group_gate_and_identity", fn: testRefreshKeepsBanGroupGateAndIdentity},
	{name: "upsert_refuses_a_registered_client_with_that_id", fn: testUpsertRefusesARegisteredClientWithThatID},
	{name: "revoke_client_refresh_tokens_touches_only_that_client", fn: testRevokeClientRefreshTokensTouchesOnlyThatClient},
	{name: "stale_sweep_keeps_group_gated_document_clients", fn: testStaleSweepKeepsGroupGatedDocumentClients},
	{name: "stale_sweep_revokes_refresh_tokens_a_returning_client_would_revive", fn: testStaleSweepRevokesRefreshTokensAReturningClientWouldRevive},
}

const documentClientID = "https://app.example.com/oauth/client.json"

func documentClient(id, name string, fetched time.Time) domain.MetadataDocumentClient {
	return domain.MetadataDocumentClient{
		ID:                      id,
		CreatedAt:               fetched,
		ClientID:                documentClientID,
		ClientName:              ptr(name),
		RedirectURIs:            json.RawMessage(`["https://app.example.com/callback"]`),
		GrantTypes:              json.RawMessage(`["authorization_code","refresh_token"]`),
		Scopes:                  json.RawMessage(`["openid"]`),
		IsPublic:                true,
		TokenEndpointAuthMethod: ptr("none"),
		ClientURI:               ptr("https://app.example.com"),
		FetchedAt:               fetched,
		ExpiresAt:               fetched.Add(time.Hour),
	}
}

func testUpsertCreatesADocumentClient(t *testing.T, r repo.Repository) {
	now := nowUTC()
	got, err := r.UpsertMetadataDocumentClient(ctx(), documentClient("doc-1", "Example App", now))
	if err != nil {
		t.Fatalf("upsert: %v", err)
	}
	if got == nil || got.ClientID != documentClientID || !got.ClientIDMetadataDocument || !got.DynamicallyRegistered {
		t.Fatalf("upsert returned %+v; want a document-derived, dynamically registered client", got)
	}
	stored, err := r.GetOAuth2ClientByClientID(ctx(), documentClientID)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if !stored.ClientIDMetadataDocument || stored.ClientName == nil || *stored.ClientName != "Example App" {
		t.Fatalf("stored client %+v does not round-trip the document", stored)
	}
	if stored.MetadataFetchedAt == nil || !stored.MetadataFetchedAt.Equal(now) {
		t.Fatalf("metadata_fetched_at = %v, want %v", stored.MetadataFetchedAt, now)
	}
	if stored.MetadataExpiresAt == nil || !stored.MetadataExpiresAt.Equal(now.Add(time.Hour)) {
		t.Fatalf("metadata_expires_at = %v, want %v", stored.MetadataExpiresAt, now.Add(time.Hour))
	}
	if len(decodeStrings(stored.RedirectURIs)) != 1 || !stored.IsPublic {
		t.Fatalf("redirect_uris/is_public did not round-trip: %+v", stored)
	}
}

func testRefreshKeepsBanGroupGateAndIdentity(t *testing.T, r repo.Repository) {
	first := nowUTC()
	created, err := r.UpsertMetadataDocumentClient(ctx(), documentClient("doc-1", "Example App", first))
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	bannedAt := first.Add(time.Minute)
	if ok, err := r.SetOAuth2ClientBanned(ctx(), documentClientID, &bannedAt, ptr("abuse")); err != nil || !ok {
		t.Fatalf("ban: ok=%v err=%v", ok, err)
	}
	if err := r.SetClientEnforceGroupAssignment(ctx(), documentClientID, true); err != nil {
		t.Fatalf("enforce group assignment: %v", err)
	}

	later := first.Add(2 * time.Hour)
	refreshed := documentClient("doc-2", "Renamed App", later)
	refreshed.RedirectURIs = json.RawMessage(`["https://app.example.com/new-callback"]`)
	got, err := r.UpsertMetadataDocumentClient(ctx(), refreshed)
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if got.BannedAt == nil || got.BannedReason == nil || *got.BannedReason != "abuse" {
		t.Fatalf("refresh cleared the ban: %+v", got)
	}
	if !got.EnforceGroupAssignment {
		t.Fatal("refresh cleared enforce_group_assignment")
	}
	if got.ID != created.ID || !got.CreatedAt.Equal(created.CreatedAt) {
		t.Fatalf("refresh changed the row identity: id %q→%q created %v→%v", created.ID, got.ID, created.CreatedAt, got.CreatedAt)
	}
	if got.ClientName == nil || *got.ClientName != "Renamed App" {
		t.Fatalf("refresh did not take the new client_name: %v", got.ClientName)
	}
	if uris := decodeStrings(got.RedirectURIs); len(uris) != 1 || uris[0] != "https://app.example.com/new-callback" {
		t.Fatalf("refresh did not take the new redirect_uris: %v", uris)
	}
	if got.MetadataExpiresAt == nil || !got.MetadataExpiresAt.Equal(later.Add(time.Hour)) {
		t.Fatalf("refresh did not move metadata_expires_at: %v", got.MetadataExpiresAt)
	}
}

func testUpsertRefusesARegisteredClientWithThatID(t *testing.T, r repo.Repository) {
	now := nowUTC()
	if err := r.CreateOAuth2Client(ctx(), domain.NewOAuth2Client{
		ID: "registered", ClientID: documentClientID, ClientName: ptr("Admin App"),
		RedirectURIs: json.RawMessage(`["https://admin.example.com/cb"]`),
		GrantTypes:   json.RawMessage(`["authorization_code"]`),
		IsPublic:     true, CreatedAt: now,
	}); err != nil {
		t.Fatalf("create registered client: %v", err)
	}
	_, err := r.UpsertMetadataDocumentClient(ctx(), documentClient("doc-1", "Squatter", now))
	if !errors.Is(err, yautherr.ErrConflict) {
		t.Fatalf("upsert over a registered client: err=%v, want ErrConflict", err)
	}
	stored, err := r.GetOAuth2ClientByClientID(ctx(), documentClientID)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if stored.ClientIDMetadataDocument || stored.ClientName == nil || *stored.ClientName != "Admin App" {
		t.Fatalf("registered client was overwritten: %+v", stored)
	}
}

func testRevokeClientRefreshTokensTouchesOnlyThatClient(t *testing.T, r repo.Repository) {
	now := nowUTC()
	seed := func(id, userID string, clientID *string) {
		t.Helper()
		if err := r.CreateRefreshToken(ctx(), domain.NewRefreshToken{
			ID: id, UserID: userID, TokenHash: "hash-" + id, FamilyID: "fam-" + id,
			ClientID: clientID, ExpiresAt: now.Add(time.Hour), CreatedAt: now,
		}); err != nil {
			t.Fatalf("seed %s: %v", id, err)
		}
	}
	seed("a1", "user-1", ptr(documentClientID))
	seed("a2", "user-2", ptr(documentClientID))
	seed("b1", "user-1", ptr("other-client"))
	seed("first-party", "user-1", nil)

	n, err := r.RevokeClientRefreshTokens(ctx(), documentClientID)
	if err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if n != 2 {
		t.Fatalf("revoked %d rows, want the client's 2", n)
	}
	for id, wantRevoked := range map[string]bool{"a1": true, "a2": true, "b1": false, "first-party": false} {
		rt, err := r.GetRefreshTokenByHash(ctx(), "hash-"+id)
		if err != nil {
			t.Fatalf("get %s: %v", id, err)
		}
		if rt.Revoked != wantRevoked {
			t.Fatalf("%s revoked=%v, want %v", id, rt.Revoked, wantRevoked)
		}
	}
	if n, err := r.RevokeClientRefreshTokens(ctx(), documentClientID); err != nil || n != 0 {
		t.Fatalf("second revoke: n=%d err=%v, want 0 and no error", n, err)
	}
}

func decodeStrings(raw json.RawMessage) []string {
	var out []string
	_ = json.Unmarshal(raw, &out)
	return out
}

// A swept document client comes back under the same client_id the next time a
// user authorizes it, without the gate an administrator set. So the sweep
// leaves a gated one alone, as it already leaves a banned one.
func testStaleSweepKeepsGroupGatedDocumentClients(t *testing.T, r repo.Repository) {
	old := nowUTC().Add(-48 * time.Hour)
	if _, err := r.UpsertMetadataDocumentClient(ctx(), documentClient("doc-1", "Example App", old)); err != nil {
		t.Fatalf("create: %v", err)
	}
	if err := r.SetClientEnforceGroupAssignment(ctx(), documentClientID, true); err != nil {
		t.Fatalf("enforce group assignment: %v", err)
	}
	other := documentClient("doc-2", "Other App", old)
	other.ClientID = "https://other.example.com/client.json"
	if _, err := r.UpsertMetadataDocumentClient(ctx(), other); err != nil {
		t.Fatalf("create ungated: %v", err)
	}

	swept, err := r.PurgeStaleDynamicClients(ctx(), nowUTC().Add(-time.Hour))
	if err != nil {
		t.Fatalf("sweep: %v", err)
	}
	if len(swept) != 1 || swept[0] != other.ClientID {
		t.Fatalf("swept %v, want only the ungated document client", swept)
	}
	if _, err := r.GetOAuth2ClientByClientID(ctx(), documentClientID); err != nil {
		t.Fatalf("the gated document client was swept: %v", err)
	}
}

// A swept document client is created again under the same client_id the next
// time a user authorizes it, so a refresh token it held must not work again.
func testStaleSweepRevokesRefreshTokensAReturningClientWouldRevive(t *testing.T, r repo.Repository) {
	old := nowUTC().Add(-48 * time.Hour)
	if _, err := r.UpsertMetadataDocumentClient(ctx(), documentClient("doc-1", "Example App", old)); err != nil {
		t.Fatalf("create: %v", err)
	}
	now := nowUTC()
	if err := r.CreateRefreshToken(ctx(), domain.NewRefreshToken{
		ID: "swept-rt", UserID: "user-1", TokenHash: "hash-swept-rt", FamilyID: "fam-swept-rt",
		ClientID: ptr(documentClientID), ExpiresAt: now.Add(time.Hour), CreatedAt: now,
	}); err != nil {
		t.Fatalf("seed refresh token: %v", err)
	}

	swept, err := r.PurgeStaleDynamicClients(ctx(), now.Add(-time.Hour))
	if err != nil {
		t.Fatalf("sweep: %v", err)
	}
	if len(swept) != 1 || swept[0] != documentClientID {
		t.Fatalf("swept %v, want the document client", swept)
	}
	if _, err := r.UpsertMetadataDocumentClient(ctx(), documentClient("doc-2", "Example App", now)); err != nil {
		t.Fatalf("create again: %v", err)
	}
	rt, err := r.GetRefreshTokenByHash(ctx(), "hash-swept-rt")
	if err != nil {
		t.Fatalf("get refresh token: %v", err)
	}
	if !rt.Revoked {
		t.Fatal("the swept client's refresh token works again now the client is back")
	}
}
