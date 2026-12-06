-- +goose Up
-- +goose StatementBegin
-- launch_metadata_vetted is true when someone vouched for a client's
-- initiate_login_uri, client_uri and logo_uri: an administrator who created
-- the client or edited them, or a registration an administrator or trusted
-- software statement made. Only then are they shown to other users, as the
-- consent screen's logo. Rows made by dynamic registration before this
-- column cannot be told apart from anonymous ones, so they start unvetted
-- until an administrator edits their launch metadata.
ALTER TABLE yauth_oauth2_clients ADD COLUMN IF NOT EXISTS launch_metadata_vetted BOOLEAN NOT NULL DEFAULT FALSE;
UPDATE yauth_oauth2_clients SET launch_metadata_vetted = TRUE WHERE NOT dynamically_registered;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
ALTER TABLE yauth_oauth2_clients DROP COLUMN IF EXISTS launch_metadata_vetted;
-- +goose StatementEnd
