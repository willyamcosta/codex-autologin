package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Codex CLI OAuth client parameters; CLIProxyAPI's built-in Codex provider refreshes
// credentials issued to this client (internal/auth/codex/openai_auth.go upstream).
const (
	codexAuthorizeURL = "https://auth.openai.com/oauth/authorize"
	codexClientID     = "app_EMoamEEZ73f0CkXaXp7hrann"
	codexRedirectURI  = "http://localhost:1455/auth/callback"
	tokenExchangeWait = time.Minute
)

// codexTokenURL is a variable so end-to-end tests can link against a local token server
// (-ldflags "-X main.codexTokenURL=...").
var codexTokenURL = "https://auth.openai.com/oauth/token"

type codexAuthorization struct {
	url      string
	state    string
	verifier string
}

type codexTokens struct {
	IDToken      string `json:"id_token"`
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresIn    int    `json:"expires_in"`
}

func newCodexAuthorization() (codexAuthorization, error) {
	state, err := randomHex(16)
	if err != nil {
		return codexAuthorization{}, err
	}
	verifier, err := randomHex(48)
	if err != nil {
		return codexAuthorization{}, err
	}
	challenge := sha256.Sum256([]byte(verifier))
	params := url.Values{
		"client_id":                  {codexClientID},
		"response_type":              {"code"},
		"redirect_uri":               {codexRedirectURI},
		"scope":                      {"openid email profile offline_access"},
		"state":                      {state},
		"code_challenge":             {base64.RawURLEncoding.EncodeToString(challenge[:])},
		"code_challenge_method":      {"S256"},
		"prompt":                     {"login"},
		"id_token_add_organizations": {"true"},
		"codex_cli_simplified_flow":  {"true"},
	}
	return codexAuthorization{url: codexAuthorizeURL + "?" + params.Encode(), state: state, verifier: verifier}, nil
}

// authorizationCode finds the helper's --raw callback line and checks it belongs to this flow.
func (authorization codexAuthorization) authorizationCode(output string) (string, error) {
	for _, line := range strings.Split(output, "\n") {
		// The terminal is raw, so answered prompts leave no newline before the helper's stdout.
		start := strings.Index(line, codexRedirectURI+"?")
		if start < 0 {
			continue
		}
		callback, err := url.Parse(strings.TrimSpace(line[start:]))
		if err != nil {
			return "", err
		}
		query := callback.Query()
		if query.Get("state") != authorization.state || query.Get("code") == "" {
			return "", errors.New("callback state mismatch")
		}
		return query.Get("code"), nil
	}
	return "", errors.New("codex-autologin returned no callback")
}

func (authorization codexAuthorization) exchange(code string) (codexTokens, error) {
	ctx, cancel := context.WithTimeout(context.Background(), tokenExchangeWait)
	defer cancel()
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {codexClientID},
		"code":          {code},
		"redirect_uri":  {codexRedirectURI},
		"code_verifier": {authorization.verifier},
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, codexTokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return codexTokens{}, err
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Accept", "application/json")
	response, err := tokenHTTPClient().Do(request)
	if err != nil {
		return codexTokens{}, fmt.Errorf("token exchange: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil || response.StatusCode != http.StatusOK {
		return codexTokens{}, fmt.Errorf("token exchange failed with status %d", response.StatusCode)
	}
	var tokens codexTokens
	if err = json.Unmarshal(body, &tokens); err != nil || tokens.AccessToken == "" {
		return codexTokens{}, errors.New("invalid token exchange response")
	}
	return tokens, nil
}

func tokenHTTPClient() *http.Client {
	proxy := loadConfig().ProxyURL
	if proxy == "" {
		return http.DefaultClient
	}
	proxyURL, err := url.Parse(proxy)
	if err != nil {
		return http.DefaultClient
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = http.ProxyURL(proxyURL)
	return &http.Client{Transport: transport}
}
