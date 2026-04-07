# Buildkite Token Exchange Example

A reference Go client for [Buildkite's OAuth Token Exchange](https://buildkite.com/docs) (RFC 8693).

This example demonstrates the full flow:

1. **Sign** a JWT assertion (RFC 7523) with your RSA or ECDSA private key
2. **Exchange** the assertion for a short-lived Buildkite API token (`bktx_` prefix)
3. **Call** the Buildkite API with the token, which is cached and automatically refreshed before expiry

## Prerequisites

- Go 1.23+
- A Buildkite OAuth Token Exchange app client ID
- An RSA or ECDSA key pair — you keep the private key; the corresponding public key is registered with Buildkite as a JWKS
- Your organization enrolled in the OAuth Token Exchange private preview

## Quick Start

```bash
# Clone the repo
git clone https://github.com/buildkite/buildkite-token-exchange-example.git
cd buildkite-token-exchange-example

# Run — defaults to listing pipelines and builds for the org
go run . -client-id CLIENT_ID -private-key ./private_key.pem -org my-org -user-email dev@co.com

# Or specify custom API paths
go run . -client-id CLIENT_ID -private-key ./private_key.pem -org my-org -user-email dev@co.com \
  /v2/organizations/my-org/pipelines /v2/organizations/my-org/builds
```

## Configuration

| Flag | Required | Description |
|------|----------|-------------|
| `-client-id` | ✅ | OAuth app client ID |
| `-private-key` | ✅ | Path to RSA or EC private key PEM |
| `-org` | ✅ | Buildkite organization slug |
| `-user-email` | ✅ | Verified email of the Buildkite user to act as |
| `-kid` | | JWT Key ID (`kid`) header — should match the `kid` of the key in your JWKS |
| `-scopes` | | Space-delimited scopes (default: `read_pipelines read_builds`). Pass `-scopes ""` to use the app's configured default scopes. |
| `-token-endpoint` | | OAuth token endpoint (default: `https://buildkite.com/oauth/token`) |
| `-api` | | API base URL (default: `https://api.buildkite.com`) |

## How It Works

### Token Exchange Flow

```
┌──────────┐      JWT Assertion      ┌───────────┐
│  Client  │ ──────────────────────▶ │ Buildkite │
│          │                         │   /oauth/ │
│          │ ◀────────────────────── │   token   │
│          │     bktx_ access token  └───────────┘
│          │
│          │     Bearer bktx_...     ┌───────────┐
│          │ ──────────────────────▶ │ Buildkite │
│          │                         │    API    │
│          │ ◀────────────────────── │           │
│          │      JSON response      └───────────┘
│          │
│          │     Bearer bktx_...     ┌───────────┐
│          │ ──────────────────────▶ │ Buildkite │
│          │                         │    API    │
│          │ ◀────────────────────── │           │
└──────────┘      JSON response      └───────────┘
```

### Architecture

The client is structured around three components:

- **`token.Exchanger`** — Signs a JWT assertion and exchanges it for a `bktx_` token via RFC 8693. This is the uncached token source that makes network calls.

- **`token.CachedSource`** — Wraps `Exchanger` with a mutex-protected cache. Returns the cached token if it's still valid, otherwise fetches a new one. Tokens are refreshed 30 seconds before expiry to avoid using expired tokens.

- **`token.AuthTransport`** — An `http.RoundTripper` that injects the Bearer token from the `CachedSource` into every outgoing request. Plug it into any `http.Client`.

This pattern mirrors Go's [`oauth2.TokenSource`](https://pkg.go.dev/golang.org/x/oauth2#TokenSource) and ensures:
- A single token is reused across many API calls
- Refresh happens transparently, 30 seconds before expiry
- Concurrent access is safe

> **Important:** Do not exchange a new token for every API request. Doing so creates unnecessary load on the authentication infrastructure and is not representative of a production client. This example intentionally caches tokens and reuses them.

### JWT Assertion (RFC 7523)

The client signs a short-lived JWT with these claims:

| Claim | Value |
|-------|-------|
| `iss` | Your app's client ID |
| `sub` | Your app's client ID |
| `aud` | The token endpoint URL |
| `iat` | Current timestamp |
| `exp` | 5 minutes from now |
| `jti` | A unique identifier for this JWT (prevents replay attacks) |

Supported signing algorithms: **RS256** (RSA) and **ES256** (ECDSA P-256 only).

> **Note:** When `kid` is absent, Buildkite tries all keys in the app's JWKS to verify the signature. If your JWKS contains multiple keys, pass `-kid` to match the key you're signing with.

### Token Exchange Request (RFC 8693)

The JWT is sent to the token endpoint as a `client_assertion`:

```
POST /oauth/token
Content-Type: application/x-www-form-urlencoded

grant_type=urn:ietf:params:oauth:grant-type:token-exchange
&client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer
&client_assertion=<signed-jwt>
&subject_token=user@example.com
&subject_token_type=urn:buildkite:params:oauth:token-type:user-email
&audience=your-org-slug
&scope=read_pipelines read_builds
```

**Buildkite-specific values:**

- **`subject_token`** — The verified email address of the Buildkite user to act as. The user must be an active member of the target organization.
- **`subject_token_type`** — Uses the Buildkite-specific URN `urn:buildkite:params:oauth:token-type:user-email`.
- **`audience`** — Set to the Buildkite organization slug (not the UUID or display name).

### Generating a Key Pair

```bash
# RSA (2048-bit)
openssl genrsa -out private_key.pem 2048
openssl rsa -in private_key.pem -pubout -out public_key.pem

# ECDSA (P-256)
openssl ecparam -name prime256v1 -genkey -noout -out private_key.pem
openssl ec -in private_key.pem -pubout -out public_key.pem
```

The public key must be registered with Buildkite as a JWKS when configuring your OAuth Token Exchange app.

## Example Output

```
$ go run . -client-id CLIENT_ID -private-key key.pem -org acme -user-email dev@co.com
[oauth request] exchanging JWT assertion for access token
[oauth response] obtained access token (expires in 1h0m0s)
[api request 1/2] GET https://api.buildkite.com/v2/organizations/acme/pipelines
[api response 1/2] 200 OK (27 items, 141.0 KB)
[api request 2/2] GET https://api.buildkite.com/v2/organizations/acme/builds
[api response 2/2] 200 OK (30 items, 1.8 MB)
```

Only one token exchange occurs — both API requests reuse the same cached token.

## Troubleshooting

### Server errors (from `/oauth/token`)

The token endpoint returns standard OAuth 2.0 error responses with an `error` code and `error_description`. Common errors:

| `error` code | Example `error_description` | Likely cause |
|---|---|---|
| `invalid_client` | "Invalid client assertion signature" | Public key in JWKS doesn't match the private key used to sign the assertion |
| `invalid_client` | "JWT `aud` claim is invalid" | The JWT `aud` claim must be the token endpoint URL (`https://buildkite.com/oauth/token`) |
| `invalid_client` | "JWT `exp` claim must be in the future" | Clock skew — ensure your system clock is accurate |
| `invalid_request` | "Subject user must be an active member of the organization" | The user email is not a member of the target organization |
| `invalid_scope` | "Requested scopes exceed grantable scopes" | Requested scopes are not in the app's configured allowed scopes |
| `invalid_target` | "Invalid audience organization" | The `audience` parameter must be the organization slug (from the URL, not the display name) |
| `unsupported_grant_type` | "Token exchange is not enabled for this organization" | OAuth Token Exchange is in private preview — your organization must be enrolled |

### Client-side errors (from this example)

| Error | Cause | Fix |
|-------|-------|-----|
| `no PEM block found` | Private key file is not PEM-encoded | Re-export the key with `openssl` in PEM format |
| `unable to parse private key` | Encrypted or unsupported key format | This example does not support passphrase-protected keys |

## License

See [LICENSE.md](LICENSE.md) (MIT)
