-- +goose Up
-- +goose StatementBegin
-- claimed_at records when the person who proved an account's mailbox took over
-- an account whose address had never been proved. Bearer access tokens issued
-- at or before it stop authenticating, and org memberships formed before it no
-- longer let that org's SSO connection sign in to the account. NULL for every
-- account that was never claimed.
ALTER TABLE yauth_users ADD COLUMN IF NOT EXISTS claimed_at timestamptz;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
ALTER TABLE yauth_users DROP COLUMN IF EXISTS claimed_at;
-- +goose StatementEnd
