package bridge

import (
	"context"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"codex-autologin/internal/auth"
	"codex-autologin/internal/session"
)

type cookieScopeTransport func(*http.Request) (*http.Response, error)

func (transport cookieScopeTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return transport(req)
}

func TestExecuteRestoresCookiesForTheirOwnOrigins(t *testing.T) {
	store := session.NewStore(filepath.Join(t.TempDir(), "sessions.json"))
	account := session.Session{Email: "user@example.test", CookieHeader: "chat_only=chat", AuthCookieHeader: "auth_only=auth"}
	if err := store.Save(account); err != nil {
		t.Fatal(err)
	}
	visited := make(map[string]bool)
	transport := cookieScopeTransport(func(req *http.Request) (*http.Response, error) {
		visited[req.URL.Host] = true
		want, forbidden := "auth_only", "chat_only"
		if req.URL.Host == "chatgpt.com" {
			want, forbidden = forbidden, want
		}
		if _, err := req.Cookie(want); err != nil {
			t.Errorf("missing cookie for %s", req.URL.Host)
		}
		if _, err := req.Cookie(forbidden); err == nil {
			t.Errorf("cookie crossed origins to %s", req.URL.Host)
		}
		return cookieScopeResponse(req), nil
	})
	_, err := Execute(context.Background(), Request{
		AuthURL:     "https://auth.openai.com/oauth/authorize?response_type=code&client_id=test&redirect_uri=http://localhost:1455/auth/callback&state=test-state",
		Credentials: auth.Credentials{Email: account.Email}, Store: store, Transport: transport,
	})
	if err != nil || !visited["auth.openai.com"] || !visited["chatgpt.com"] {
		t.Fatalf("cookie restoration failed: %v", err)
	}
}

func cookieScopeResponse(req *http.Request) *http.Response {
	resp := &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{}`)), Request: req}
	if req.URL.Host == "auth.openai.com" {
		resp.StatusCode = http.StatusFound
		resp.Header.Set("Location", "http://localhost:1455/auth/callback?code=test-code&state=test-state")
	}
	return resp
}
