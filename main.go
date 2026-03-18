// Command buildkite-token-exchange-example demonstrates Buildkite's
// OAuth Token Exchange (RFC 8693) flow with proper token caching.
//
// It exchanges a signed JWT assertion for a short-lived Buildkite API
// token, caches it in memory, and automatically refreshes it before
// expiry. Multiple API calls reuse the same token.
//
// Usage:
//
//	go run . -client-id CLIENT_ID -private-key key.pem -org my-org -user-email dev@co.com \
//	  /v2/organizations/my-org/pipelines /v2/organizations/my-org/builds
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"time"
)

func main() {
	var (
		clientID       = flag.String("client-id", "", "Buildkite OAuth app client ID (required)")
		privateKeyFile = flag.String("private-key", "", "path to RSA or EC private key PEM (required)")
		orgSlug        = flag.String("org", "", "Buildkite organization slug (required)")
		userEmail      = flag.String("user-email", "", "Buildkite user email (required)")
		kid            = flag.String("kid", "", "JWT key ID (kid) header — should match the kid in your JWKS")
		scopes         = flag.String("scopes", "read_pipelines read_builds", "space-delimited scopes")
		tokenEndpoint  = flag.String("token-endpoint", "https://buildkite.com/oauth/token", "OAuth token endpoint")
		apiBase        = flag.String("api", "https://api.buildkite.com", "Buildkite API base URL")
	)
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: %s [flags] [api-path ...]\n\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "Exchanges a JWT assertion for a Buildkite API token and makes API requests.\n")
		fmt.Fprintf(os.Stderr, "The token is cached and reused across requests, refreshing before expiry.\n\n")
		fmt.Fprintf(os.Stderr, "Example:\n")
		fmt.Fprintf(os.Stderr, "  %s -client-id CLIENT_ID -private-key key.pem -org my-org -user-email dev@co.com \\\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "    /v2/organizations/my-org/pipelines /v2/organizations/my-org/builds\n\n")
		fmt.Fprintf(os.Stderr, "Flags:\n")
		flag.PrintDefaults()
	}
	flag.Parse()

	if *clientID == "" || *privateKeyFile == "" || *orgSlug == "" || *userEmail == "" {
		flag.Usage()
		os.Exit(1)
	}

	privKey, err := loadPrivateKey(*privateKeyFile)
	if err != nil {
		log.Fatalf("Loading private key: %v", err)
	}

	// Build the token source: signs a JWT assertion and exchanges it for
	// a Buildkite API token via RFC 8693. The cached wrapper ensures we
	// only call the token endpoint when the token is expired or about to
	// expire (within a 30-second grace window).
	exchanger := &tokenExchanger{
		clientID:      *clientID,
		orgSlug:       *orgSlug,
		userEmail:     *userEmail,
		kid:           *kid,
		scopes:        *scopes,
		tokenEndpoint: *tokenEndpoint,
		privateKey:    privKey,
	}
	tokenSource := newCachedTokenSource(exchanger)

	// Verify we can obtain a token before making API calls.
	log.Print("[oauth request] exchanging JWT assertion for access token")
	tok, err := tokenSource.Token()
	if err != nil {
		log.Fatalf("[oauth response] token exchange failed: %v", err)
	}
	log.Printf("[oauth response] obtained access token (expires in %s)", time.Until(tok.expiresAt).Round(time.Second))

	// Wrap http.DefaultTransport so every outgoing request automatically
	// gets a valid Bearer token injected.
	client := &http.Client{
		Timeout: 30 * time.Second,
		Transport: &authTransport{
			source: tokenSource,
			base:   http.DefaultTransport,
		},
	}

	// Determine which API paths to call.
	paths := flag.Args()
	if len(paths) == 0 {
		paths = []string{
			fmt.Sprintf("/v2/organizations/%s/pipelines", *orgSlug),
			fmt.Sprintf("/v2/organizations/%s/builds", *orgSlug),
		}
	}

	// Make multiple requests to demonstrate token reuse.
	for i, path := range paths {
		apiURL := strings.TrimRight(*apiBase, "/") + "/" + strings.TrimLeft(path, "/")
		log.Printf("[api request %d/%d] GET %s", i+1, len(paths), apiURL)

		resp, err := client.Get(apiURL)
		if err != nil {
			log.Fatalf("[api request %d/%d] failed: %v", i+1, len(paths), err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			log.Fatalf("[api response %d/%d] reading body failed: %v", i+1, len(paths), err)
		}

		log.Printf("[api response %d/%d] %s (%s)", i+1, len(paths), resp.Status, summarizeBody(body))

		if resp.StatusCode >= 400 {
			os.Exit(1)
		}
	}
}

// summarizeBody returns a short summary of the response: item count
// (for JSON arrays) and size.
func summarizeBody(body []byte) string {
	size := formatSize(len(body))

	var arr []json.RawMessage
	if json.Unmarshal(body, &arr) == nil {
		return fmt.Sprintf("%d items, %s", len(arr), size)
	}

	return size
}

func formatSize(bytes int) string {
	switch {
	case bytes >= 1024*1024:
		return fmt.Sprintf("%.1f MB", float64(bytes)/(1024*1024))
	case bytes >= 1024:
		return fmt.Sprintf("%.1f KB", float64(bytes)/1024)
	default:
		return fmt.Sprintf("%d B", bytes)
	}
}
