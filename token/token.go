// Package token implements a Buildkite token exchanger client.
package token

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"encoding/hex"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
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

	httpBodyPreviewLen = 200
)

// Token holds an access token and its absolute expiry time.
type Token struct {
	accessToken string
	expiresAt   time.Time
}

// Expiry returns the token expiry time.
func (t *Token) Expiry() time.Time { return t.expiresAt }

// valid returns true if the token exists and won't expire within the
// grace window. It does *not* check for cryptographic validity of the
// token content.
func (t *Token) valid() bool {
	if t == nil || t.accessToken == "" {
		return false
	}
	return time.Now().Add(refreshGrace).Before(t.expiresAt)
}

// Source provides access tokens on demand.
type Source interface {
	// Token returns a valid token, fetching a new one if necessary.
	Token() (*Token, error)
}

// CachedSource wraps another tokenSource and caches the result.
// It only calls the underlying source when the cached token is missing
// or about to expire. All access is protected by a mutex so it's safe
// for concurrent use.
type CachedSource struct {
	mu      sync.Mutex
	source  Source
	current *Token
}

func NewCachedSource(source Source) *CachedSource {
	return &CachedSource{source: source}
}

// Token inspects the cached token, if present, to see if it has
// not yet expired. If so, it returns the cached token, otherwise
// it requests a new token from its source and caches the result.
func (c *CachedSource) Token() (*Token, error) {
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

// AuthTransport is an http.RoundTripper that injects a Bearer token
// from a tokenSource into every outgoing request. Use it to build an
// http.Client that automatically authenticates.
type AuthTransport struct {
	Source Source
	Base   http.RoundTripper
}

// RoundTrip implements http.RoundTripper.
func (t *AuthTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	// Per https://pkg.go.dev/net/http#RoundTripper:
	//
	// "RoundTrip must always close the body, including on errors, ..."
	reqBodyClosed := false
	if req.Body != nil {
		defer func() {
			if !reqBodyClosed {
				req.Body.Close() //nolint:errcheck // req.Body is only used in a read-only manner.
			}
		}()
	}

	tok, err := t.Source.Token()
	if err != nil {
		return nil, fmt.Errorf("obtaining token: %w", err)
	}

	// Clone the request so we don't mutate the caller's original.
	r := req.Clone(req.Context())
	r.Header.Set("Authorization", "Bearer "+tok.accessToken)

	// req.Body is assumed to be closed by base.
	reqBodyClosed = true
	return t.Base.RoundTrip(r)
}

// Exchanger implements tokenSource by signing a JWT assertion
// (RFC 7523) and exchanging it for a Buildkite API token via the
// OAuth 2.0 Token Exchange grant (RFC 8693).
type Exchanger struct {
	ClientID   string
	OrgSlug    string
	UserEmail  string
	KID        string
	Scopes     string
	Endpoint   string
	PrivateKey crypto.Signer
	HTTPClient *http.Client
}

// Token performs the token exchange and returns a new token.
func (e *Exchanger) Token() (*Token, error) {
	assertion, err := e.signAssertion()
	if err != nil {
		return nil, fmt.Errorf("signing assertion: %w", err)
	}

	return e.exchange(assertion)
}

func (e *Exchanger) signAssertion() (string, error) {
	jti, err := newJTI()
	if err != nil {
		return "", fmt.Errorf("generating jti: %w", err)
	}

	now := time.Now()
	claims := jwt.MapClaims{
		"iss": e.ClientID,
		"sub": e.ClientID,
		"aud": e.Endpoint,
		"iat": now.Unix(),
		"exp": now.Add(5 * time.Minute).Unix(),
		"jti": jti,
	}

	var method jwt.SigningMethod
	switch k := e.PrivateKey.(type) {
	case *rsa.PrivateKey:
		method = jwt.SigningMethodRS256
	case *ecdsa.PrivateKey:
		if k.Curve.Params().BitSize != 256 {
			return "", fmt.Errorf("only P-256 ECDSA keys are supported (got P-%d)", k.Curve.Params().BitSize)
		}
		method = jwt.SigningMethodES256
	default:
		return "", fmt.Errorf("unsupported key type %T", e.PrivateKey)
	}

	t := jwt.NewWithClaims(method, claims)
	if e.KID != "" {
		t.Header["kid"] = e.KID
	}
	return t.SignedString(e.PrivateKey)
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

func (e *Exchanger) exchange(assertion string) (*Token, error) {
	params := url.Values{
		"grant_type":            {grantTypeTokenExchange},
		"client_assertion_type": {clientAssertionTypeJWTBearer},
		"client_assertion":      {assertion},
		"subject_token":         {e.UserEmail},
		"subject_token_type":    {subjectTokenTypeUserEmail},
		"audience":              {e.OrgSlug},
	}
	if e.Scopes != "" {
		params.Set("scope", e.Scopes)
	}

	resp, err := e.HTTPClient.Post(e.Endpoint, "application/x-www-form-urlencoded", strings.NewReader(params.Encode()))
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
		if len(preview) > httpBodyPreviewLen {
			preview = preview[:httpBodyPreviewLen] + "…"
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
	expiresIn := time.Duration(tok.ExpiresIn) * time.Second
	if expiresIn <= refreshGrace {
		return nil, fmt.Errorf("token TTL %v is too short (must be greater than %v refresh grace)", expiresIn, refreshGrace)
	}

	return &Token{
		accessToken: tok.AccessToken,
		expiresAt:   time.Now().Add(expiresIn),
	}, nil
}

// newJTI generates a random 128-bit hex string for use as a JWT ID (jti).
func newJTI() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// LoadPrivateKey reads a PEM-encoded RSA or ECDSA private key from disk.
func LoadPrivateKey(path string) (crypto.Signer, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("no PEM block found in %s", path)
	}

	parsers := []func([]byte) (crypto.Signer, error){
		// First try PKCS#1 (RSA only)
		func(b []byte) (crypto.Signer, error) {
			return x509.ParsePKCS1PrivateKey(b)
		},
		// Next try PKCS#8 (RSA or ECDSA)
		func(b []byte) (crypto.Signer, error) {
			parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
			if err != nil {
				return nil, err
			}
			signer, ok := parsed.(crypto.Signer)
			if !ok {
				return nil, fmt.Errorf("parsed key does not implement crypto.Signer")
			}
			return signer, nil
		},
		// Lastly try EC private key format
		func(b []byte) (crypto.Signer, error) {
			return x509.ParseECPrivateKey(b)
		},
	}

	var parseErr error
	for _, parse := range parsers {
		signer, err := parse(block.Bytes)
		if err != nil {
			parseErr = errors.Join(parseErr, err)
			continue
		}
		return signer, nil
	}
	return nil, fmt.Errorf("unable to parse private key: %v", parseErr)
}
