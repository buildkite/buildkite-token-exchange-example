package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	grantTypeTokenExchange       = "urn:ietf:params:oauth:grant-type:token-exchange"
	clientAssertionTypeJWTBearer = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
	subjectTokenTypeUserEmail    = "urn:buildkite:params:oauth:token-type:user-email"

	// refreshGrace is how far before expiry we proactively refresh.
	// The default token TTL is 3600s (1 hour), so 30s is negligible.
	refreshGrace = 30 * time.Second
)

// token holds an access token and its absolute expiry time.
type token struct {
	accessToken string
	expiresAt   time.Time
}

// valid returns true if the token exists and won't expire within the
// grace window.
func (t *token) valid() bool {
	if t == nil || t.accessToken == "" {
		return false
	}
	return time.Now().Add(refreshGrace).Before(t.expiresAt)
}

// tokenSource provides access tokens on demand.
type tokenSource interface {
	// Token returns a valid token, fetching a new one if necessary.
	Token() (*token, error)
}

// --- cachedTokenSource ---------------------------------------------------
//
// cachedTokenSource wraps another tokenSource and caches the result.
// It only calls the underlying source when the cached token is missing
// or about to expire. All access is protected by a mutex so it's safe
// for concurrent use.

type cachedTokenSource struct {
	mu      sync.Mutex
	source  tokenSource
	current *token
}

func newCachedTokenSource(source tokenSource) *cachedTokenSource {
	return &cachedTokenSource{source: source}
}

func (c *cachedTokenSource) Token() (*token, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.current.valid() {
		return c.current, nil
	}

	tok, err := c.source.Token()
	if err != nil {
		return nil, err
	}

	c.current = tok
	return tok, nil
}

// --- authTransport -------------------------------------------------------
//
// authTransport is an http.RoundTripper that injects a Bearer token
// from a tokenSource into every outgoing request. Use it to build an
// http.Client that automatically authenticates.

type authTransport struct {
	source tokenSource
	base   http.RoundTripper
}

func (t *authTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	tok, err := t.source.Token()
	if err != nil {
		return nil, fmt.Errorf("obtaining token: %w", err)
	}

	// Clone the request so we don't mutate the caller's original.
	r := req.Clone(req.Context())
	r.Header.Set("Authorization", "Bearer "+tok.accessToken)
	return t.base.RoundTrip(r)
}

// --- tokenExchanger ------------------------------------------------------
//
// tokenExchanger implements tokenSource by signing a JWT assertion
// (RFC 7523) and exchanging it for a Buildkite API token via the
// OAuth 2.0 Token Exchange grant (RFC 8693).

type tokenExchanger struct {
	clientID      string
	orgSlug       string
	userEmail     string
	kid           string
	scopes        string
	tokenEndpoint string
	privateKey    crypto.Signer
}

func (e *tokenExchanger) Token() (*token, error) {
	assertion, err := e.signAssertion()
	if err != nil {
		return nil, fmt.Errorf("signing assertion: %w", err)
	}

	return e.exchange(assertion)
}

func (e *tokenExchanger) signAssertion() (string, error) {
	now := time.Now()
	claims := jwt.MapClaims{
		"iss": e.clientID,
		"sub": e.clientID,
		"aud": e.tokenEndpoint,
		"iat": now.Unix(),
		"exp": now.Add(5 * time.Minute).Unix(),
	}

	var method jwt.SigningMethod
	switch k := e.privateKey.(type) {
	case *rsa.PrivateKey:
		method = jwt.SigningMethodRS256
	case *ecdsa.PrivateKey:
		if k.Curve.Params().BitSize != 256 {
			return "", fmt.Errorf("only P-256 ECDSA keys are supported (got P-%d)", k.Curve.Params().BitSize)
		}
		method = jwt.SigningMethodES256
	default:
		return "", fmt.Errorf("unsupported key type %T", e.privateKey)
	}

	t := jwt.NewWithClaims(method, claims)
	if e.kid != "" {
		t.Header["kid"] = e.kid
	}
	return t.SignedString(e.privateKey)
}

type tokenEndpointResponse struct {
	AccessToken     string `json:"access_token"`
	IssuedTokenType string `json:"issued_token_type"`
	TokenType       string `json:"token_type"`
	ExpiresIn       int    `json:"expires_in"`
	Scope           string `json:"scope"`
}

type tokenEndpointError struct {
	Error       string `json:"error"`
	Description string `json:"error_description"`
}

// httpClient is used for token exchange requests, with a reasonable timeout.
var httpClient = &http.Client{Timeout: 10 * time.Second}

func (e *tokenExchanger) exchange(assertion string) (*token, error) {
	params := url.Values{
		"grant_type":            {grantTypeTokenExchange},
		"client_assertion_type": {clientAssertionTypeJWTBearer},
		"client_assertion":      {assertion},
		"subject_token":         {e.userEmail},
		"subject_token_type":    {subjectTokenTypeUserEmail},
		"audience":              {e.orgSlug},
	}
	if e.scopes != "" {
		params.Set("scope", e.scopes)
	}

	resp, err := httpClient.Post(e.tokenEndpoint, "application/x-www-form-urlencoded", strings.NewReader(params.Encode()))
	if err != nil {
		return nil, fmt.Errorf("token request: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("reading token response: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		var oauthErr tokenEndpointError
		if json.Unmarshal(body, &oauthErr) == nil && oauthErr.Error != "" {
			return nil, fmt.Errorf("%s: %s (HTTP %d)", oauthErr.Error, oauthErr.Description, resp.StatusCode)
		}
		preview := string(body)
		if len(preview) > 200 {
			preview = preview[:200] + "…"
		}
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, preview)
	}

	var tok tokenEndpointResponse
	if err := json.Unmarshal(body, &tok); err != nil {
		return nil, fmt.Errorf("parsing token response: %w", err)
	}
	if tok.AccessToken == "" {
		return nil, fmt.Errorf("token endpoint returned empty access_token")
	}
	// Reject tokens shorter than the refresh grace window — otherwise the
	// cached token source would refresh on every call, defeating caching.
	if tok.ExpiresIn <= int(refreshGrace/time.Second) {
		return nil, fmt.Errorf("token TTL %ds is too short (must be greater than %s refresh grace)", tok.ExpiresIn, refreshGrace)
	}

	return &token{
		accessToken: tok.AccessToken,
		expiresAt:   time.Now().Add(time.Duration(tok.ExpiresIn) * time.Second),
	}, nil
}

// --- key loading ---------------------------------------------------------

// loadPrivateKey reads a PEM-encoded RSA or ECDSA private key from disk.
func loadPrivateKey(path string) (crypto.Signer, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("no PEM block found in %s", path)
	}

	// Try PKCS#1 (RSA only)
	if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return key, nil
	}

	// Try PKCS#8 (RSA or ECDSA)
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		// Try EC private key format
		if ecKey, ecErr := x509.ParseECPrivateKey(block.Bytes); ecErr == nil {
			return ecKey, nil
		}
		return nil, fmt.Errorf("unable to parse private key: %v", err)
	}

	signer, ok := parsed.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("parsed key does not implement crypto.Signer")
	}
	return signer, nil
}
