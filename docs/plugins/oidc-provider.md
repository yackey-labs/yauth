# OIDC identity provider (oidc + oauth2_server + asym_jwt)

Turning yauth into an OpenID Connect provider / OAuth2 authorization server —
the setup behind "log in with us", SSO, and MCP servers — is **four plugins
working together**, wired with the Go builder API:

| Plugin          | Role in the IdP                                                                 |
| --------------- | ------------------------------------------------------------------------------ |
| `emailpassword` | the actual login (how a user authenticates before consenting)                   |
| `asymjwt`       | RS256/ES256 signing key + `/.well-known/jwks.json` so RPs can verify tokens     |
| `oauth2server`  | `/authorize`, `/oauth/token`, consent, introspection, revocation, device, DCR  |
| `oidc`          | `/.well-known/openid-configuration` discovery + `/userinfo`                     |

You can wire this stack two ways — both are fully supported:

- **`yauth.yaml` + `NewFromConfig`** — declarative; secrets/keys come from
  `*_env` fields. Best when you want config-as-data. (See the YAML example below.)
- **Builder API** — `yauth.New(...).WithPlugin(...)`; programmatic. Required when
  you also call `mcpauth.Mount`/`Guard` (MCP), since those are Go-only.

## Canonical, compile-tested examples

Copy from these — they are built in CI, so they never drift from the API:

- **`examples/oidc`** — `asymjwt` + `oidc` + `emailpassword` + `bearer`: discovery, JWKS, userinfo.
- **`examples/oauth2server`** — `oauth2server` + `emailpassword` + `bearer`: full authorize → consent → token → introspect → revoke walkthrough.

A full provider combines both:

> Casing: the Go builder takes the JWS-canonical **uppercase** `"RS256"`/`"ES256"`
> (it becomes the token `alg` header). In `yauth.yaml` the `key_type` field is
> case-insensitive (`rs256` or `RS256` both validate).

```go
asym, err := asymjwt.New(asymjwt.Config{
    KeyType:        "RS256",        // or "ES256"
    PrivateKeyPath: priv,           // PEM path; or PrivateKeyPEM []byte
    PublicKeyPath:  pub,
    KID:            "yauth-key-1",
})
// ... handle err ...

ya, err := yauth.New(repo, yauth.NewDefaultConfig()).
    WithJWTSecret(hs256Secret).                                  // HS256 fallback signer
    WithPlugin(emailpassword.New(emailpassword.Config{})).
    WithPlugin(bearer.New(bearer.Config{})).
    WithPlugin(asym).                                            // RS256/ES256 + JWKS
    WithPlugin(oauth2server.New(oauth2server.Config{
        Issuer:   "https://idp.example.com",                    // see "Issuer" below
        BasePath: "/api/auth",                                  // must match your mount
    })).
    WithPlugin(oidc.New(oidc.Config{
        Issuer:   "https://idp.example.com",
        BasePath: "/api/auth",
    })).
    Build()
```

### Same stack via `yauth.yaml`

`NewFromConfig` wires all of these. Secrets and keys are referenced by env var /
path so the file is safe to commit. `issuer`/`base_path` default to
`server.base_url`/`server.prefix` and are shared by `oidc` and `oauth2_server`
so their metadata can never disagree.

```yaml
server:
  base_url: https://idp.example.com   # the IdP issuer
  prefix: /api/auth
plugins:
  email_password: { enabled: true }
  bearer:
    enabled: true
    jwt_secret_env: JWT_SECRET        # HS256 secret (also seeds WithJWTSecret)
  asym_jwt:
    enabled: true
    key_type: rs256                   # case-insensitive in yaml
    private_key_path: /etc/yauth/keys/private.pem
    public_key_path: /etc/yauth/keys/public.pem
    key_id: yauth-key-1
  oidc:
    enabled: true
  oauth2_server:
    enabled: true
    dcr_enabled: true                 # anonymous loopback DCR for local MCP clients
```

```go
ya, err := yauth.NewFromConfig(ctx, cfg) // cfg from yauthcfg.Load("yauth.yaml")
```

## How the plugins depend on each other

These are real, code-level behaviors (not config rules) — get them wrong and the
IdP degrades silently rather than erroring:

- **`oidc` advertises the authorize/token/end-session endpoints only when
  `oauth2server` is also loaded**, and `registration_endpoint` only when
  `oauth2server` also has DCR enabled (that flag is what routes
  `/oauth/register` at all). `oidc` alone serves *only* discovery +
  `/userinfo` — no login flow. For a real provider, load both.
- **`oidc`/`oauth2server` sign with `asymjwt` when present, else fall back to
  HS256.** Without `asymjwt` there is no JWKS, so the discovery doc omits
  `jwks_uri` and `id_token_signing_alg_values_supported` entirely rather than
  naming a route that does not exist — relying parties cannot verify tokens
  against a public key. **Load `asymjwt` for any provider RPs will validate
  tokens from.**
- **`/userinfo` returns only the claims the caller's credential was granted.**
  A session cookie, a user-scoped API key and a first-party bearer token are
  unrestricted and get everything; a delegated OAuth2 access token gets
  `email`/`email_verified` under the `email` scope, `name` under `profile` and
  `groups` under `groups`. An org-scoped (service-account) API key is refused
  with 403 — it has no user identity of its own.
- **`private_key_jwt` assertions are bound to this server and single-use.** The
  `aud` must be this deployment's issuer, its base URL, or the advertised
  `token_endpoint`; a `jti` is required and is burned on first use; `exp` may
  not be more than 24h out. Clients must also be registered with
  `token_endpoint_auth_method: private_key_jwt` (or none recorded).
- **`oauth2server` needs a signing key from *somewhere*** — the `asymjwt` signer,
  or an HS256 secret via `WithJWTSecret(...)`. Token issuance, introspection, and
  DCR registration-access-tokens fail without one.
- **`private_key_jwt` client auth requires `asymjwt`** (it verifies against the
  client's JWKS using the asymmetric path).

## Mounting — `y.Mount`

Mount the built `*YAuth` with `y.Mount(mux, yauth.MountOptions{})`. The default
layout is the single-tenant-IdP norm: the API under `/api/auth` (the ecosystem
default the Vue/SolidJS components expect) **plus** the discovery documents
aliased at the host root. Set `Issuer` to the bare origin and `BasePath` to the
API prefix (here `/api/auth`) so the root discovery doc's `issuer` matches the
URL clients fetch it from. See `yauth docs mounting` for the full guide,
including the `DiscoveryAtRoot` toggle and the issuer-as-identity rule.

```go
mux := http.NewServeMux()
y.Mount(mux, yauth.MountOptions{}) // API under /api/auth + discovery at root
```

The low-level `y.Router()` (mount it yourself under any prefix via
`http.StripPrefix`) remains available for custom routing.

## The `.well-known` surface

With `asymjwt` + `oauth2server` + `oidc` mounted under `BasePath` (e.g.
`/api/auth`), and root discovery on by default via `y.Mount`:

| Path                                                  | RFC / spec        | Served by      |
| ----------------------------------------------------- | ----------------- | -------------- |
| `{BasePath}/.well-known/openid-configuration`         | OIDC Discovery    | `oidc`         |
| `{BasePath}/.well-known/oauth-authorization-server`   | RFC 8414          | `oauth2server` |
| `{BasePath}/.well-known/jwks.json`                    | JWK Set           | `asymjwt`      |
| `/.well-known/openid-configuration` (root alias)      | OIDC Discovery    | `oidc`         |
| `/.well-known/oauth-authorization-server` (root alias)| RFC 8414          | `oauth2server` |
| `/.well-known/jwks.json` (root alias)                 | JWK Set           | `asymjwt`      |

The root aliases are byte-identical to the prefixed docs (the documents are built
from `Issuer`/`BasePath`, not the request path). Disable them by setting
`MountOptions.DiscoveryAtRoot` to an explicit `false` when the issuer is not the
bare origin.

(For an MCP server you also expose RFC 9728 protected-resource metadata at the
*root* via `mcpauth.Mount` — see `yauth docs mcp`.)

## Issuer

`Issuer` is the literal `iss` claim and the origin used to build the absolute
URLs in the discovery documents: `base = Issuer + BasePath`. Set `Issuer` to the
**exact public origin clients reach** (scheme + host), e.g.
`https://idp.example.com`, with `BasePath: "/api/auth"`. If `Issuer` disagrees
with the host clients actually use, strict OAuth/OIDC clients reject the
metadata. Behind a proxy, set it to the external origin, not the internal one.

## Dynamic client registration (DCR, RFC 7591)

Off by default. Enable with `DCREnabled: true` on `oauth2server.Config`:

- With `DCREnabled: true`, **public loopback-only clients** (all `redirect_uris`
  are `http`/`https` on `localhost`/`127.0.0.1`/`::1`) that ask only for the
  `authorization_code` and `refresh_token` grants may register **anonymously**
  — exactly what local MCP / native-app clients (e.g. Claude Code) need.
  Non-loopback, custom-scheme (`com.example.app://localhost/cb`), confidential,
  `device_code` or `client_credentials` registrations require an authenticated
  admin.
- Every registration path (DCR and `POST /oauth2/clients`) refuses grant and
  response types outside the advertised `grant_types_supported` /
  `response_types_supported`. `POST /oauth2/clients` also refuses
  `is_public: false` with `token_endpoint_auth_method: "none"`, and the token
  endpoint honours `none` only for public clients. An existing confidential
  client stored with `none` authenticates with its secret
  (`client_secret_basic` or `client_secret_post`).
- `DCRRequireAdminForLoopback: true` — restore strict mode: every registration
  needs an admin.
- `DCRAllowConfidentialClients: true` — allow DCR to mint confidential clients
  (default is public/PKCE only).
- An anonymous registration's `client_uri`, `logo_uri` and `initiate_login_uri`
  are accepted but neither stored nor echoed, so an unvetted client cannot put a
  link or a logo in front of other users. A registration made by an admin or
  backed by a trusted `software_statement` keeps them (and must send valid
  values).

Anonymous loopback registration is an unauthenticated POST — rate-limit it at
your edge. See `yauth docs mcp` for the full MCP + DCR walkthrough and
`docs/mcp/SECURITY.md` for the threat model.

## Client ID Metadata Documents (CIMD)

**On by default.** A client may use an `https` URL as its `client_id`; the URL
serves a JSON document with the client's metadata
([draft-ietf-oauth-client-id-metadata-document](https://datatracker.ietf.org/doc/draft-ietf-oauth-client-id-metadata-document/)).
This is how MCP clients that do not register ahead of time connect. Both
metadata documents advertise `client_id_metadata_document_supported: true`.

What happens:

- The first time a **signed-in user** starts `/oauth/authorize` with an unseen
  `https` `client_id`, the server fetches the document, checks it, and stores the
  client (`source: "metadata_document"`). The anonymous endpoints (`/oauth/token`,
  `/oauth/device/code`, `/oauth/revoke`, `/oauth/introspect`) never fetch an
  unseen URL; they answer `invalid_client`.
- The consent payload says where the client came from: `client.source`,
  `client.host` (the document's host) and `client.loopback_redirect`. The
  Vue `ConsentScreen` and `mcpauth.HTMLConsentHandler` show the host, label the
  client "Self-published", and warn when the code is about to go to localhost.
- The document's `client_id` must equal the URL exactly. A document with a
  `client_secret`, a shared-secret auth method (`client_secret_basic`,
  `client_secret_post`, `client_secret_jwt`), private key material, no
  `client_name`, no `redirect_uris`, or no `authorization_code` grant is refused.
  So is a document whose member names differ from these only in case
  (`CLIENT_ID`), and a URL with a query, fragment, user info, dot segments, no
  path, or a host that is not plain ASCII (write an internationalized host in
  its `xn--` form; percent-encoded hosts and IPv6 zones are refused). A
  refused client is never redirected to: `/authorize` answers `400
  invalid_client` (or `503 temporarily_unavailable` when the document could not
  be read).
- Clients are public (`none`, PKCE) unless the document lists
  `private_key_jwt` with `jwks` or `jwks_uri` and an `asymjwt` signer is loaded.
  They get `authorization_code` and `refresh_token` only, and cannot introspect.
  A `jwks_uri` is fetched under the same rules as the document below (64 KiB
  cap), never under `AllowPrivateNetworkJWKSURI`. At most four are fetched at
  once, so a token or revocation request from such a client can wait up to
  twice `CIMDFetchTimeout` for its keys: once for a free fetch, once for the
  fetch itself.
- Fetches refuse private, loopback, link-local and cloud-metadata addresses, do
  not follow redirects, send no cookies or credentials, ask for
  `application/json`, and stop at 5 KiB and 5 s. The document is cached for its
  `Cache-Control: max-age`, kept between 1 minute and 24 hours (1 hour without
  one). A cached document keeps working for up to 24 hours while its host is
  down. After a failed re-fetch the server answers from that result for the
  minimum cache lifetime (1 minute) before it tries again, so repeated requests
  do not each fetch and audit.
- If a later fetch finds a document whose `client_id` no longer matches, the
  client's refresh tokens are revoked and
  `oauth2.client.metadata_document.client_id_mismatch` is audited. First use is
  audited as `oauth2.client.registered` with `source: client_id_metadata_document`,
  changes as `oauth2.client.metadata_document.changed`, refusals as
  `oauth2.client.metadata_document.rejected`.
- Admins see these clients under `/oauth2/clients/{id}` (URL-escape the id).
  They can ban them and gate them by group; the ban survives re-fetches. They can
  also set what the document does not: `post_logout_redirect_uris`, the
  back-channel logout settings, `initiate_login_uri` and `logo_uri`. `name`,
  `redirect_uris`, `scopes`, `client_uri` and `public_key_pem` come from the
  document and answer `409` to `PATCH`, as do key and secret rotation.

Restrict or turn it off:

```yaml
plugins:
  oauth2_server:
    enabled: true
    cimd_allowed_hosts: ["*.example.com", "claude.ai"]  # only these hosts
    cimd_denied_hosts: ["bad.example.com"]              # wins over allowed
    # cimd_enabled: false                               # turn it off
```

`*.example.com` matches any name under `example.com`, not `example.com`
itself. The Go fields are `CIMDEnabled`, `CIMDAllowedHosts`,
`CIMDDeniedHosts`, plus `CIMDMaxDocumentBytes`, `CIMDFetchTimeout`,
`CIMDMinCacheTTL`, `CIMDMaxCacheTTL`, `CIMDDefaultCacheTTL`,
`CIMDStaleIfError` and `CIMDAllowPrivateNetwork` (development only).

## Managing clients (admin API)

`GET /oauth2/clients` and `GET /oauth2/clients/{id}` describe each client with:

- `source`: `registered` (created with `POST /oauth2/clients`),
  `dynamic_registration` (created through `POST /oauth/register`, anonymously,
  by an admin or with a trusted `software_statement`, or by a federation
  handshake) or `metadata_document` (CIMD, above).
- `last_used_at`: roughly when the client last obtained a token, by any grant.
  It is written at most once a minute per client and is absent for a client
  that has never been used.

`PATCH /oauth2/clients/{id}` changes only the fields it is sent:

- `name` renames the client (trimmed; `""` clears it; at most 200 characters).
- `redirect_uris` and `scopes` replace the registration, under the rules
  registration applies. Authorization codes and open consent prompts bound to a
  removed URI or scope are refused. Stored consent is per client and scope, so a
  removed scope also stops being granted on refresh.
- `backchannel_logout_uri` (here and on create) must be `https`, or `http` to a
  loopback host, with no fragment or userinfo; `""` clears it. Delivery still
  refuses private addresses unless `AllowPrivateBackchannelLogoutURI` is set.
  That setting no longer admits plain `http` to an in-cluster host: such a
  value now gets `400`, so serve the RP's endpoint over `https`. Values stored
  before this check keep working.
- `initiate_login_uri`, `client_uri` and `logo_uri` set here mark the client's
  launch metadata as vetted, so its logo shows on the consent screen. If nobody
  had vouched for the client's launch metadata yet (an anonymously registered
  or metadata document client), the launch fields the PATCH leaves out are
  cleared rather than vouched for unseen, so send every one to keep. A metadata
  document client keeps the `client_uri` its document sets.
- Logout, launcher, ban, group and key fields as before.

A refused field writes nothing, including the other fields in the same body.
`name`, `redirect_uris` and `scopes` edits are audited as `oauth2.client.updated`
with the previous and new values.

`POST /oauth2/clients/{id}/rotate-secret` gives a confidential client a new
secret, returned once as `{client, client_secret}`. The old secret stops working
at once; tokens already issued are kept, and refreshing them needs the new
secret. Two rotations at the same moment both answer `200`, but only the secret
from the one written last works. Public, `private_key_jwt` and metadata document clients answer `409`.
Each rotation is audited as `oauth2.client.secret_rotated` (without the secret).

Only an install admin can call these routes. A dynamically registered client
has no management endpoint of its own, so it cannot change its registration.

## Consent UI

`oauth2server`'s `/authorize` returns a JSON consent *payload*, not a page. Render
it with:

- **SPA:** `OAuthConsentPage` / `ConsentScreen` from `@yackey-labs/yauth-ui-vue`
  (route them at your `ConsentPath`, e.g. `/authorize`). See `yauth docs typescript/setup`.
- **Non-SPA:** `mcpauth.HTMLConsentHandler` renders a server-side consent page.

Besides the request's scopes and signed `request_id`/`csrf_token`, the payload
carries `client` (`id`, `name`, `logo_uri`, `source`, `host`, `redirect_host`,
`loopback_redirect`) and `user` (`id`, `email`, `display_name`): who is signed in
and about to grant access.

`logo_uri` is sent only when someone vouched for it: the client was created by
an admin, by an admin's or trusted statement's dynamic registration, or an admin
set its launch metadata with PATCH. A dynamically registered client from before
this release starts unvetted, because it may have registered anonymously, and
its logo stays off the consent screen until an admin sets it.

## Related

- `yauth docs mcp` — stand up an MCP server (DCR + OIDC + protected-resource metadata)
- `yauth docs bearer` — the bearer/JWT plugin
- `yauth docs typescript/setup` — frontend wiring
