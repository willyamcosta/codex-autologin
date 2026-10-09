package bridge

import (
	"errors"
	"fmt"
	"net/url"
	"strings"

	"codex-autologin/internal/auth"
)

type OAuthRequest struct {
	RawURL       string
	ClientID     string
	RedirectURI  string
	ResponseType string
	State        string
	Scope        string
}

func ParseOAuthURL(raw string) (OAuthRequest, error) {
	trimmed := strings.TrimSpace(raw)
	if err := auth.ValidateOAuthURL(trimmed); err != nil {
		return OAuthRequest{}, err
	}
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return OAuthRequest{}, fmt.Errorf("parse authorize url: %w", err)
	}
	if parsed.Scheme != "https" && parsed.Scheme != "http" {
		return OAuthRequest{}, fmt.Errorf("invalid scheme: %s", parsed.Scheme)
	}
	q := parsed.Query()
	req := OAuthRequest{
		RawURL:       trimmed,
		ClientID:     q.Get("client_id"),
		RedirectURI:  q.Get("redirect_uri"),
		ResponseType: q.Get("response_type"),
		State:        q.Get("state"),
		Scope:        q.Get("scope"),
	}
	if req.ClientID == "" {
		return req, errors.New("missing client_id in authorize url")
	}
	if req.RedirectURI == "" {
		return req, errors.New("missing redirect_uri in authorize url")
	}
	return req, nil
}
