package bridge

import (
	"context"
	"net/http"
	"path/filepath"
	"testing"

	"codex-autologin/internal/auth"
	"codex-autologin/internal/session"
)

func TestFailedPasswordDoesNotReplaceSavedCredential(t *testing.T) {
	store := session.NewStore(filepath.Join(t.TempDir(), "sessions.json"))
	if err := store.SaveAccount("user@example.test", "accepted-password", ""); err != nil {
		t.Fatal(err)
	}
	transport := &fakeBridgeTripper{responses: map[string]mockResp{
		"/oauth/authorize":              {status: http.StatusFound, location: "https://auth.openai.com/log-in/password"},
		"/log-in/password":              {status: http.StatusOK, body: "password"},
		"/sentinel/req":                 {status: http.StatusOK, body: `{"token":"sentinel","proofofwork":{"required":false}}`},
		"/api/accounts/password/verify": {status: http.StatusUnauthorized, body: `{"error":"invalid password"}`},
	}}
	_, err := Execute(context.Background(), Request{
		AuthURL:     "https://auth.openai.com/oauth/authorize?response_type=code&client_id=test&redirect_uri=http://localhost:1455/auth/callback&state=test",
		Credentials: auth.Credentials{Email: "user@example.test", Password: "rejected-password"},
		Store:       store, Transport: transport,
	})
	if err == nil {
		t.Fatal("rejected password was reported as a successful login")
	}
	account, found, err := store.Load("user@example.test")
	if err != nil || !found || account.Password != "accepted-password" {
		t.Fatal("failed login replaced the accepted password")
	}
}

func TestEmailLoginDoesNotSaveUnusedPassword(t *testing.T) {
	store := session.NewStore(filepath.Join(t.TempDir(), "sessions.json"))
	if err := store.SaveAccount("user@example.test", "accepted-password", ""); err != nil {
		t.Fatal(err)
	}
	transport := &fakeBridgeTripper{responses: map[string]mockResp{
		"/oauth/authorize":                       {status: http.StatusFound, location: "https://auth.openai.com/email-verification"},
		"/log-in/password":                       {status: http.StatusFound, location: "https://auth.openai.com/email-verification"},
		"/email-verification":                    {status: http.StatusOK},
		"/api/accounts/client_auth_session_dump": {status: http.StatusOK, body: `{"client_auth_session":{"session_id":"test-session","email":"user@example.test"}}`},
		"/sentinel/req":                          {status: http.StatusOK, body: `{"token":"sentinel","proofofwork":{"required":false}}`},
		"/api/accounts/email-otp/validate":       {status: http.StatusOK, body: `{"continue_url":"http://localhost:1455/auth/callback?code=authorization-code&state=test"}`},
	}}
	_, err := Execute(context.Background(), Request{
		AuthURL: testPasswordPromptAuthURL, Store: store, Transport: transport,
		Credentials:   auth.Credentials{Email: "user@example.test", Password: "unused-password"},
		PromptEmailOT: func(string) (string, error) { return "123456", nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	account, found, err := store.Load("user@example.test")
	if err != nil || !found || account.Password != "accepted-password" {
		t.Fatal("email login replaced the saved password without verifying the new value")
	}
}
