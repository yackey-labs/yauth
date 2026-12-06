-- name: CreateOAuth2Client :exec
INSERT INTO yauth_oauth2_clients (id, client_id, client_secret_hash, redirect_uris, client_name, grant_types, scopes, is_public, created_at, token_endpoint_auth_method, public_key_pem, jwks_uri, banned_at, banned_reason, post_logout_redirect_uris, backchannel_logout_uri, backchannel_logout_session_required, dynamically_registered, initiate_login_uri, client_uri, logo_uri, enforce_group_assignment, launch_metadata_vetted)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23);

-- name: TouchOAuth2ClientLastUsed :execrows
UPDATE yauth_oauth2_clients SET last_used_at = $2 WHERE client_id = $1;

-- name: SetOAuth2ClientLaunchMetadata :execrows
UPDATE yauth_oauth2_clients
SET initiate_login_uri = $2, client_uri = $3, logo_uri = $4, launch_metadata_vetted = TRUE
WHERE client_id = $1;

-- name: SetOAuth2ClientRedirectURIsAndScopes :execrows
UPDATE yauth_oauth2_clients
SET redirect_uris = COALESCE(sqlc.narg('redirect_uris'), redirect_uris),
    scopes = COALESCE(sqlc.narg('scopes'), scopes)
WHERE client_id = sqlc.arg('client_id');

-- name: SetOAuth2ClientName :execrows
UPDATE yauth_oauth2_clients
SET client_name = sqlc.narg('client_name')
WHERE client_id = sqlc.arg('client_id') AND NOT client_id_metadata_document;

-- name: RotateOAuth2ClientSecret :execrows
UPDATE yauth_oauth2_clients
SET client_secret_hash = sqlc.arg('client_secret_hash')
WHERE client_id = sqlc.arg('client_id') AND NOT is_public AND NOT client_id_metadata_document;

-- name: SetOAuth2ClientLogout :execrows
UPDATE yauth_oauth2_clients
SET post_logout_redirect_uris = $2, backchannel_logout_uri = $3, backchannel_logout_session_required = $4
WHERE client_id = $1;

-- name: ListOAuth2ClientsWithBackchannelLogout :many
SELECT * FROM yauth_oauth2_clients WHERE backchannel_logout_uri IS NOT NULL AND backchannel_logout_uri <> '';

-- name: GetOAuth2ClientByClientID :one
SELECT * FROM yauth_oauth2_clients WHERE client_id = $1 LIMIT 1;

-- name: SetOAuth2ClientBanned :one
UPDATE yauth_oauth2_clients
SET banned_at = $2, banned_reason = $3
WHERE client_id = $1
RETURNING *;

-- name: RotateOAuth2ClientPublicKey :execrows
UPDATE yauth_oauth2_clients SET public_key_pem = $2 WHERE client_id = $1;

-- name: ListBannedOAuth2Clients :many
SELECT * FROM yauth_oauth2_clients WHERE banned_at IS NOT NULL ORDER BY banned_at DESC;

-- name: SetOAuth2ClientEnforceGroupAssignment :execrows
UPDATE yauth_oauth2_clients SET enforce_group_assignment = $2 WHERE client_id = $1;

-- name: CreateAuthorizationCode :exec
INSERT INTO yauth_authorization_codes (id, code_hash, client_id, user_id, scopes, redirect_uri, code_challenge, code_challenge_method, expires_at, used, nonce, created_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12);

-- name: GetAuthorizationCodeByHash :one
SELECT * FROM yauth_authorization_codes WHERE code_hash = $1 AND used = false LIMIT 1;

-- name: GetUsedAuthorizationCodeByHash :one
SELECT * FROM yauth_authorization_codes WHERE code_hash = $1 AND used = true LIMIT 1;

-- name: MarkAuthorizationCodeUsed :execrows
UPDATE yauth_authorization_codes SET used = true WHERE id = $1 AND used = false;

-- name: ConsumeAuthorizationCode :one
UPDATE yauth_authorization_codes
SET used = true
WHERE code_hash = $1 AND used = false AND expires_at > NOW()
RETURNING *;

-- name: CreateConsent :exec
INSERT INTO yauth_consents (id, user_id, client_id, scopes, created_at)
VALUES ($1, $2, $3, $4, $5);

-- name: GetConsentByUserAndClient :one
SELECT * FROM yauth_consents WHERE user_id = $1 AND client_id = $2 LIMIT 1;

-- name: ListConsentsByUserID :many
SELECT * FROM yauth_consents WHERE user_id = $1;

-- name: DeleteConsentsByUserID :execrows
DELETE FROM yauth_consents WHERE user_id = $1;

-- name: UpdateConsentScopes :execrows
UPDATE yauth_consents SET scopes = $2 WHERE id = $1;

-- name: CreateDeviceCode :exec
INSERT INTO yauth_device_codes (id, device_code_hash, user_code, client_id, scopes, user_id, status, interval, expires_at, last_polled_at, created_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11);

-- name: GetDeviceCodeByUserCodePending :one
SELECT * FROM yauth_device_codes
WHERE user_code = $1 AND status = 'pending' AND expires_at > NOW()
LIMIT 1;

-- name: GetDeviceCodeByDeviceCodeHash :one
SELECT * FROM yauth_device_codes WHERE device_code_hash = $1 LIMIT 1;

-- name: UpdateDeviceCodeStatus :execrows
UPDATE yauth_device_codes SET status = $2, user_id = $3 WHERE id = $1
  AND ((status = 'pending' AND $2 <> 'consumed') OR (status = 'approved' AND $2 = 'consumed'));

-- name: UpdateDeviceCodeLastPolled :execrows
UPDATE yauth_device_codes SET last_polled_at = $2 WHERE id = $1;

-- name: UpdateDeviceCodeInterval :execrows
UPDATE yauth_device_codes SET interval = $2 WHERE id = $1;

-- name: CreateOIDCNonce :exec
INSERT INTO yauth_oidc_nonces (id, nonce_hash, authorization_code_id, created_at)
VALUES ($1, $2, $3, $4);

-- name: GetOIDCNonceByHash :one
SELECT * FROM yauth_oidc_nonces WHERE nonce_hash = $1 LIMIT 1;

-- name: DeleteOIDCNonce :execrows
DELETE FROM yauth_oidc_nonces WHERE id = $1;

-- name: ListOAuth2Clients :many
SELECT * FROM yauth_oauth2_clients ORDER BY created_at DESC;

-- name: UpsertMetadataDocumentClient :one
INSERT INTO yauth_oauth2_clients (
    id, client_id, client_name, redirect_uris, grant_types, scopes, is_public,
    created_at, token_endpoint_auth_method, jwks_uri, jwks, client_uri,
    post_logout_redirect_uris, dynamically_registered, client_id_metadata_document,
    metadata_fetched_at, metadata_expires_at
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, '[]', TRUE, TRUE, $13, $14)
ON CONFLICT (client_id) DO UPDATE SET
    client_name = EXCLUDED.client_name,
    redirect_uris = EXCLUDED.redirect_uris,
    grant_types = EXCLUDED.grant_types,
    scopes = EXCLUDED.scopes,
    is_public = EXCLUDED.is_public,
    token_endpoint_auth_method = EXCLUDED.token_endpoint_auth_method,
    jwks_uri = EXCLUDED.jwks_uri,
    jwks = EXCLUDED.jwks,
    client_uri = EXCLUDED.client_uri,
    metadata_fetched_at = EXCLUDED.metadata_fetched_at,
    metadata_expires_at = EXCLUDED.metadata_expires_at
WHERE yauth_oauth2_clients.client_id_metadata_document
RETURNING *;
