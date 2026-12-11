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

type fakeBridgeTripper struct {
	responses map[string]mockResp
}

type mockResp struct {
	status   int
	headers  map[string]string
	body     string
	location string
}

func (f *fakeBridgeTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	urlStr := req.URL.String()
	for prefix, m := range f.responses {
		if strings.Contains(urlStr, prefix) {
			h := make(http.Header)
			for k, v := range m.headers {
				h.Set(k, v)
			}
			if m.location != "" {
				h.Set("Location", m.location)
			}
			return &http.Response{
				StatusCode: m.status,
				Header:     h,
				Body:       io.NopCloser(strings.NewReader(m.body)),
				Request:    req,
			}, nil
		}
	}
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader("")),
		Request:    req,
	}, nil
}

func TestParseOAuthURL(t *testing.T) {
	raw := "https://auth.openai.com/oauth/authorize?response_type=code&client_id=app_123&redirect_uri=http%3A%2F%2Flocalhost%3A1455%2Fauth%2Fcallback&state=state_abc"
	req, err := ParseOAuthURL(raw)
	if err != nil {
		t.Fatalf("ParseOAuthURL() error = %v", err)
	}
	if req.ClientID != "app_123" {
		t.Errorf("ClientID = %q, want app_123", req.ClientID)
	}
	if req.RedirectURI != "http://localhost:1455/auth/callback" {
		t.Errorf("RedirectURI = %q", req.RedirectURI)
	}
	if req.State != "state_abc" {
		t.Errorf("State = %q, want state_abc", req.State)
	}
}

func TestExecuteCachedSessionFastPath(t *testing.T) {
	tempDir := t.TempDir()
	store := session.NewStore(filepath.Join(tempDir, "sessions.json"))
	_ = store.Save(session.Session{
		Email:        "user@example.test",
		Password:     "accepted-password",
		CookieHeader: "auth-session-minimized=valid-tok",
	})

	tripper := &fakeBridgeTripper{
		responses: map[string]mockResp{
			"/oauth/authorize": {
				status:   http.StatusFound,
				location: "http://localhost:1455/auth/callback?code=auth_code_xyz&state=state_abc",
			},
		},
	}

	ctx := context.Background()
	res, err := Execute(ctx, Request{
		AuthURL:     "https://auth.openai.com/oauth/authorize?response_type=code&client_id=app_123&redirect_uri=http://localhost:1455/auth/callback&state=state_abc",
		Credentials: auth.Credentials{Email: "user@example.test", Password: "unused-password"},
		Store:       store,
		Transport:   tripper,
	})
	if err != nil {
		t.Fatalf("Execute() error = %v", err)
	}
	if res.Code != "auth_code_xyz" {
		t.Errorf("Code = %q, want auth_code_xyz", res.Code)
	}
	if res.State != "state_abc" {
		t.Errorf("State = %q, want state_abc", res.State)
	}
	stored, found, err := store.Load("user@example.test")
	if err != nil || !found || stored.Password != "accepted-password" {
		t.Fatal("cached login replaced the saved password with an unused value")
	}
}

func TestExecuteFreshLogin(t *testing.T) {
	tempDir := t.TempDir()
	store := session.NewStore(filepath.Join(tempDir, "sessions.json"))

	tripper := &fakeBridgeTripper{
		responses: map[string]mockResp{
			"/oauth/authorize": {
				status:   http.StatusFound,
				location: "https://auth.openai.com/log-in",
			},
			"/auth/login": {
				status: http.StatusOK,
				body:   `<html>login</html>`,
			},
			"/api/auth/csrf": {
				status: http.StatusOK,
				body:   `{"csrfToken":"csrf_test"}`,
			},
			"/api/auth/signin/openai": {
				status: http.StatusOK,
				body:   `{"url":"https://auth.openai.com/log-in/password"}`,
			},
			"/log-in/password": {
				status: http.StatusOK,
				body:   `<html>pass</html>`,
			},
			"/sentinel/req": {
				status: http.StatusOK,
				body:   `{"token":"sentinel_tok","proofofwork":{"required":false}}`,
			},
			"/api/accounts/password/verify": {
				status: http.StatusOK,
				body:   `{"continue_url":"http://localhost:1455/auth/callback?code=fresh_code&state=fresh_state","method":"GET"}`,
			},
		},
	}

	ctx := context.Background()
	res, err := Execute(ctx, Request{
		AuthURL: "https://auth.openai.com/oauth/authorize?response_type=code&client_id=app_123&redirect_uri=http://localhost:1455/auth/callback&state=fresh_state",
		Credentials: auth.Credentials{
			Email:    "user@example.test",
			Password: "secret-password",
		},
		Store:     store,
		Transport: tripper,
	})
	if err != nil {
		t.Fatalf("Execute() fresh login error = %v", err)
	}
	if res.Code != "fresh_code" {
		t.Errorf("Code = %q, want fresh_code", res.Code)
	}
	if res.State != "fresh_state" {
		t.Errorf("State = %q, want fresh_state", res.State)
	}
	stored, found, err := session.NewStore(filepath.Join(tempDir, "sessions.json")).Load("user@example.test")
	if err != nil || !found || stored.Password != "secret-password" {
		t.Fatal("successful login did not remember the accepted password")
	}
}
