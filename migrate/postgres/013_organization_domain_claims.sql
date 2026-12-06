-- +goose Up
-- +goose StatementBegin
-- A domain claim proves nothing until DNS verifies it, yet
-- ux_yauth_organization_domains_canonical made the FIRST claim on a domain,
-- verified or not, the only one the deployment would ever accept. Any account
-- could create an org and park a pending claim on someone else's domain, and
-- the real owner could then never claim or verify it.
--
-- From here on several orgs may hold pending claims on one domain, an org may
-- hold one claim per domain, and at most one claim per domain may be verified.
-- No row is changed or removed.
--
-- The old constraint allowed one row per domain, so no existing data can break
-- either new unique index. A database whose constraint was dropped by hand
-- could hold two verified claims on a domain; choosing which org keeps it is
-- not a migration's decision, so it stops with the domains named. Find them
-- with:
--
--   SELECT domain_canonical, array_agg(organization_id)
--     FROM yauth_organization_domains WHERE status = 'verified'
--    GROUP BY domain_canonical HAVING count(*) > 1;
DO $$
DECLARE
    contested text;
BEGIN
    SELECT string_agg(domain_canonical, ', ')
      INTO contested
      FROM (
        SELECT domain_canonical
          FROM yauth_organization_domains
         WHERE status = 'verified'
         GROUP BY domain_canonical
        HAVING count(*) > 1
      ) d;

    IF contested IS NOT NULL THEN
        RAISE EXCEPTION
            'yauth migration 013: these domains are verified by more than one organization: %. '
            'Release all but one claim on each, then re-run. List them with: SELECT domain_canonical, '
            'array_agg(organization_id) FROM yauth_organization_domains WHERE status = ''verified'' '
            'GROUP BY domain_canonical HAVING count(*) > 1;', contested;
    END IF;
END $$;
-- +goose StatementEnd

-- +goose StatementBegin
ALTER TABLE yauth_organization_domains DROP CONSTRAINT IF EXISTS ux_yauth_organization_domains_canonical;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE UNIQUE INDEX IF NOT EXISTS ux_yauth_organization_domains_verified
    ON yauth_organization_domains (domain_canonical) WHERE status = 'verified';
-- +goose StatementEnd

-- +goose StatementBegin
CREATE UNIQUE INDEX IF NOT EXISTS ux_yauth_organization_domains_canonical_org
    ON yauth_organization_domains (domain_canonical, organization_id);
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
-- Restoring one-row-per-domain is only possible once every domain has a single
-- claim again. Rather than delete claims, stop with the domains named.
DO $$
DECLARE
    shared text;
BEGIN
    SELECT string_agg(domain_canonical, ', ')
      INTO shared
      FROM (
        SELECT domain_canonical
          FROM yauth_organization_domains
         GROUP BY domain_canonical
        HAVING count(*) > 1
      ) d;

    IF shared IS NOT NULL THEN
        RAISE EXCEPTION
            'yauth migration 013 down: these domains are claimed by more than one row: %. '
            'Release the extra claims, then re-run.', shared;
    END IF;
END $$;
-- +goose StatementEnd

-- +goose StatementBegin
DROP INDEX IF EXISTS ux_yauth_organization_domains_canonical_org;
DROP INDEX IF EXISTS ux_yauth_organization_domains_verified;
ALTER TABLE yauth_organization_domains
    ADD CONSTRAINT ux_yauth_organization_domains_canonical UNIQUE (domain_canonical);
-- +goose StatementEnd
