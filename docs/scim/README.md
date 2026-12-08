# SCIM 2.0 provisioning (yauth-go #27 / yauth Rust #95)

yauth-go speaks SCIM 2.0 (RFC 7643 + RFC 7644) so IdPs (Okta, Entra ID, OneLogin) can push user lifecycle events into a yauth-go tenant out-of-band of SSO sign-in. This complements the federated SSO flow from #23 / #25 — SSO handles "this user logged in", SCIM handles "this user joined / changed roles / left the company".

> **Status**: shipped. memrepo is canonical for tests. The gormrepo backend inherits SCIM via the existing organization + membership + external-identity repos; no new schema in this PR.

## OpenAPI conformance

SCIM endpoints are deliberately **NOT** registered in `openapi.json`. SCIM uses the RFC 7644 §3.12 error envelope (`schemas[]` array + `status` as a string), which doesn't map onto the generic OpenAPI helpers without polluting them. The generated TS client therefore omits SCIM endpoints — IdPs talk to SCIM directly via HTTP, not via the JS client. The yauth Rust side does the same; the strict `openapi-conformance.py` gate is happy with both specs omitting the SCIM tree.

## Endpoint surface

All endpoints live under `<mount>/scim/v2/organizations/{org_id}/...`, where `<mount>` is the prefix the yauth router is mounted under — the ecosystem default `/api/auth` (via `y.Mount`), so the public path is `/api/auth/scim/v2/organizations/{org_id}/...`. The SCIM plugin does **not** bake an `/api` segment into its own paths; that comes from the mount prefix, like every other plugin. Set `scim.Config.BasePath` to that same mount prefix so the `Location` / `$ref` URLs in responses point at where the routes actually live. Every request authenticates via `Authorization: Bearer <key>` where `<key>` is an **org-scoped API key** (yauth-go #19) bound to that same `{org_id}`.

| Method  | Path                              | Effect                                                                   |
|---------|-----------------------------------|--------------------------------------------------------------------------|
| `POST`  | `/Users`                          | Create or attach (idempotent on `externalId` → 200 with existing record) |
| `GET`   | `/Users`                          | Paginated list of users with a membership in this org                    |
| `GET`   | `/Users/{id}`                     | Fetch one (404 if not a member of this org)                              |
| `PUT`   | `/Users/{id}`                     | Full replace — display name, active, role-via-groups                     |
| `PATCH` | `/Users/{id}`                     | RFC 7644 §3.5.2 add/replace/remove                                       |
| `DELETE`| `/Users/{id}`                     | Remove the user's membership; the user row persists for audit retention  |
| `POST`  | `/Groups`                         | Set membership for a built-in role                                       |
| `GET`   | `/Groups`                         | List built-in roles as virtual groups                                    |
| `GET`   | `/Groups/{id}`                    | Fetch one virtual group + its members                                    |
| `PUT`   | `/Groups/{id}`                    | Replace group membership (demotes any user not in payload)               |
| `PATCH` | `/Groups/{id}`                    | Add / remove members                                                     |
| `DELETE`| `/Groups/{id}`                    | Demote all members of the group to `member`                              |
| `GET`   | `/ServiceProviderConfig`          | Server capabilities                                                      |
| `GET`   | `/Schemas`                        | Core User + Core Group schema descriptors                                |
| `GET`   | `/ResourceTypes`                  | Resource type descriptors                                                |

All responses carry `Content-Type: application/scim+json` (RFC 7644 §3.8). All error responses use the RFC 7644 §3.12 error envelope:

```json
{
  "schemas": ["urn:ietf:params:scim:api:messages:2.0:Error"],
  "status": "401",
  "scimType": "invalidCredentials",
  "detail": "missing Authorization header"
}
```

## Mapping

| SCIM concept           | yauth-go concept                                                            |
|------------------------|-----------------------------------------------------------------------------|
| `User`                 | `domain.User` + `domain.Membership` in this org                             |
| `User.externalId`      | `domain.ExternalIdentity` keyed by `(Provider="scim:<org_id>", ExternalID=<...>)` |
| `User.active: false`   | `Membership.Status = suspended` (NOT a user delete)                         |
| `User.groups[]`        | Best built-in role wins (owner > admin > billing_admin > member > viewer). Unknown role names are ignored. |
| `DELETE /Users/{id}`   | Remove **membership only**; the user row persists                           |
| `Group`                | A built-in role (owner / admin / billing_admin / member / viewer) — virtual; not a first-class entity |
| `Group.id`             | `role:<rolename>` (e.g. `role:admin`)                                       |

## Idempotency

- `POST /Users` with a previously-seen `externalId` returns the existing record as **200 OK** (not 409, not 201). IdPs retry aggressively; this prevents duplicate provisioning.
- `PUT` / `PATCH` are naturally idempotent.
- `DELETE` on a user not in this org returns **404**, not 204. Returning 204 on out-of-scope users would silently mask wrong-org IdP misconfigurations.

## Filter syntax

Supported subset of RFC 7644 §3.4.2.2:

| Operator | Example                                       | Notes                       |
|----------|-----------------------------------------------|-----------------------------|
| `eq`     | `userName eq "alice@acme.com"`                | Case-insensitive on strings |
| `co`     | `displayName co "Alice"`                      | Substring contains          |
| `sw`     | `userName sw "al"`                            | Starts-with                 |
| `and`    | `userName sw "a" and active eq true`          | Conjunction (no `or`)       |

Unsupported tokens (`or`, `pr`, `gt`, parenthesised groups, complex multi-valued filters like `emails[type eq "work"].value`) are rejected with `400 invalidFilter` so callers can detect missing capability rather than silently get partial results.

## Pagination (RFC 7644 §3.4)

```
GET /Users?startIndex=1&count=100
```

- `startIndex` is 1-based. Values < 1 clamp to 1.
- `count` defaults to **100**, capped at **500**.
- Response envelope: `{ schemas, totalResults, startIndex, itemsPerPage, Resources }`.
- Wildly large `startIndex` (e.g. `99999999999`) returns 200 OK with an empty `Resources` array — never 500.

## Security

- Each org-scoped API key MUST match the URL's `{org_id}` exactly. Mismatches return 403 `invalidValue`, NEVER 200. (Pentest case 1.)
- An email change that would collide with another existing yauth user returns 409 `uniqueness`. We NEVER silently merge accounts. (Pentest case 2.)
- **`POST /Users` will not adopt an account belonging to another tenant.** yauth users are global, so an existing `userName` may belong to any org. A POST naming one binds to that account only where your org can already claim it — the user is **already a member of your org** (any membership status, so re-provisioning someone you previously de-provisioned still works), or the address sits under a **verified** `OrganizationDomain` of your org. Otherwise: 409 `uniqueness`. Provisioning a genuinely new address is unaffected. Without this, an org-A key could post an org-B user's address, mint an org-A membership for them, and from there rewrite their global login email or trip the global `active:false` kill switch.
- **`PUT`/`PATCH` will only repoint a `userName` into a domain your org has VERIFIED.** `userName` is the user's *global* login identity — the address `/auth/forgot-password` resolves — and a SCIM key is scoped to one org, not to the account. Previously the only check was "is this address taken by someone else", so an address nobody held sailed through: an org admin could point any member's login at a mailbox they controlled and redeem a password reset, inheriting that member's global role and every other org they belong to. A rename to an address outside a verified `OrganizationDomain` of your org now returns 409 `uniqueness`. This is the same bar `POST /Users` already applies to adoption. **Cross-domain renames via SCIM require you to add and verify the domain first.**
- **A genuine rename terminates every session and revokes every refresh token** for that user. The account is now reachable from a different mailbox, so nothing minted under the old one may keep working. A routine profile sync that re-sends the same `userName` is *not* a rename and leaves credentials alone.
- **`userName` is normalised to lower case** before it is stored or looked up. `yauth_users.email` is unique over plain text and every other credential path lower-cases, so SCIM's mixed case used to slip past `GetUserByEmail` entirely — the cross-tenant adoption guard, the collision check and POST idempotency all silently did not run, and a second global account was minted for an address another tenant already owned. `userName` values that are empty or not an address are rejected with 400 `invalidValue` rather than written.
- **`active: false` from one org cannot be undone by another.** It suspends the whole account and removes the user from that org's groups; if the group removal fails the request returns 500, so retry it. A later `active: true` (or a `PUT` without `active`) from any org reactivates that org's membership, but the account stays suspended while any org still holds the user's membership as suspended. The suspension lifts on the `active: true` that clears the last suspended membership, or when the org holding the last one `DELETE`s the user and another org still has them as an active member. After `active: false` then `DELETE` from the user's only org, the account stays suspended. Groups are not restored: push them again after reactivating.
- **`GET /Users` reports `active` for your org's membership, not the account.** While another org still has the user deprovisioned, your org can show `active: true` although the account cannot sign in.
- **A suspended (or invited) membership grants nothing through that org's groups**: no `enforce_group_assignment` app access, no `groups` claim entry, and no group-derived per-app roles.
- **`POST /Users` never overwrites the role on a membership that already exists.** SCIM provisions people; roles are administered through the organizations API. Re-POSTing an existing member still updates their status (so re-provisioning works) but leaves `owner`/`admin` intact. New memberships still default to `member`.
- Unknown schema URNs in `schemas[]` are rejected with 400 `invalidSyntax` rather than passed through. Arbitrary extension JSON does NOT get persisted. (Pentest cases 3 + 4.)
- DELETE on a user not a member of the URL's org returns 404, not 204. (Pentest case 5.)
- **The API key's role and permissions are enforced.** A SCIM key must hold `members:view` to read, and `members:view` + `members:invite` + `members:change_role` + `members:remove` to write (create, replace, patch, delete, and every `/Groups` write). Under the default catalogue that means a **read-only** SCIM key is `role: "viewer"` (or any role) with `permissions: ["members:view"]`, and a **provisioning** key is `role: "admin"`. The key's `permissions` list narrows its role, never widens it — a key minted at `role: "admin"` with `permissions: ["members:view"]` is read-only. Refusals are 403, and nothing is written.
- **Legacy keys are grandfathered, loudly.** A key carrying *neither* a role *nor* a permission list — the shape produced by the setup steps below before this was enforced — keeps full SCIM access and logs a `WARN` (once per key, per process) naming the key id. Set `scim.Config{RequireKeyPermissions: true}` to refuse those keys with 403 instead; do it once every SCIM key in the deployment has been re-minted with a role or permissions. New deployments should set it from the start.
- Audit events fire on every SCIM operation. The actor is `scim_api_key:<key_id>` — yauth-go NEVER logs the bearer token, even masked. (Pentest cases 6 + 7.)

## Operator setup (high level)

1. **Mount** the SCIM plugin alongside the API key + organizations plugins:

   ```go
   y, _ := yauth.NewYAuthBuilder(repo, yauth.Config{...}).
       WithPlugin(apikey.New(apikey.Config{})).
       WithPlugin(organizations.New(organizations.Config{})).
       WithPlugin(scim.New(scim.Config{})).
       Build()
   ```

2. **Mint** an org-scoped API key from the org admin UI (yauth-go #19) **with `role: "admin"`** (a full-lifecycle SCIM connector), or with `permissions: ["members:view"]` for a read-only directory sync. The plaintext is `yak_<16hex>_<32hex>` (legacy 8-hex prefixes still work) and shown once — paste it into the IdP's SCIM connector config.
3. **Give** the IdP admin the **SCIM Base URL** for their org: `{base}/api/auth/scim/v2/organizations/{org_id}`.
4. **Per-IdP config**: see [`okta.md`](./okta.md), [`entra.md`](./entra.md), [`onelogin.md`](./onelogin.md).

## Deliberate non-features (MVP)

- **Bulk endpoint** (RFC 7644 §3.7) — declared unsupported on `/ServiceProviderConfig`.
- **ETag concurrency** — last-writer-wins; concurrent `PATCH` ops both succeed and the last one wins. Documented to admins.
- **Sort** — `?sortBy` is tolerated but ignored.
- **Enterprise extension persistence** — `urn:ietf:params:scim:schemas:extension:enterprise:2.0:User` is recognised in `schemas[]` but its fields (`employeeNumber`, `department`, etc.) are NOT persisted. The response strips them.

## Verifying with curl

```bash
ORG=11111111-1111-7111-8111-111111111111
KEY=yak_<prefix>_<secret>
BASE=https://yauth.example.com

# Discover capabilities
curl -H "Authorization: Bearer $KEY" \
     -H "Accept: application/scim+json" \
     "$BASE/api/auth/scim/v2/organizations/$ORG/ServiceProviderConfig"

# Create a user
curl -H "Authorization: Bearer $KEY" \
     -H "Content-Type: application/scim+json" \
     -X POST "$BASE/api/auth/scim/v2/organizations/$ORG/Users" \
     -d '{
       "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
       "userName": "alice@acme.com",
       "displayName": "Alice",
       "externalId": "okta-001",
       "emails": [{"value": "alice@acme.com", "primary": true}],
       "active": true
     }'

# List users
curl -H "Authorization: Bearer $KEY" \
     "$BASE/api/auth/scim/v2/organizations/$ORG/Users?count=10"

# Filter
curl -H "Authorization: Bearer $KEY" \
     "$BASE/api/auth/scim/v2/organizations/$ORG/Users?filter=userName%20eq%20%22alice@acme.com%22"
```

## Audit events

| `event_type`                  | Fires on                       |
|-------------------------------|--------------------------------|
| `scim_user_created`           | POST /Users (new record)       |
| `scim_user_create_idempotent` | POST /Users (existing record)  |
| `scim_user_replaced`          | PUT /Users/{id}                |
| `scim_user_patched`           | PATCH /Users/{id}              |
| `scim_user_deleted`           | DELETE /Users/{id}             |

Every event records `actor = "scim_api_key:<key_id>"`, `target = <user id>`, `org_id = <org_id>`. The bearer token itself never appears.
