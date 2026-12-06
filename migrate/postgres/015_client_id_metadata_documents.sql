-- +goose Up
-- +goose StatementBegin
-- OAuth Client ID Metadata Documents (draft-ietf-oauth-client-id-metadata-document):
-- a client whose client_id is an https URL serving its own metadata. The row is
-- the cache of the last valid document, so bans, group gates, consent and the
-- stale-client sweep work on these clients exactly as on registered ones.
--
-- client_id_metadata_document marks the row as document-derived; only such rows
-- are refreshed from the network. metadata_fetched_at / metadata_expires_at say
-- when the document was read and when it must be read again. jwks holds an
-- inline JSON Web Key Set for a private_key_jwt client (jwks_uri already exists).
-- Existing rows keep false / NULL.
ALTER TABLE yauth_oauth2_clients ADD COLUMN IF NOT EXISTS client_id_metadata_document BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE yauth_oauth2_clients ADD COLUMN IF NOT EXISTS metadata_fetched_at TIMESTAMPTZ;
ALTER TABLE yauth_oauth2_clients ADD COLUMN IF NOT EXISTS metadata_expires_at TIMESTAMPTZ;
ALTER TABLE yauth_oauth2_clients ADD COLUMN IF NOT EXISTS jwks TEXT;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
ALTER TABLE yauth_oauth2_clients DROP COLUMN IF EXISTS jwks;
ALTER TABLE yauth_oauth2_clients DROP COLUMN IF EXISTS metadata_expires_at;
ALTER TABLE yauth_oauth2_clients DROP COLUMN IF EXISTS metadata_fetched_at;
ALTER TABLE yauth_oauth2_clients DROP COLUMN IF EXISTS client_id_metadata_document;
-- +goose StatementEnd
