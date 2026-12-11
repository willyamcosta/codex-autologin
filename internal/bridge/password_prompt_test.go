package bridge

import (
	"context"
	"net/http"
	"path/filepath"
	"testing"

	"codex-autologin/internal/auth"
	"codex-autologin/internal/session"
)

func TestPasswordChallengePromptsOnceAndReusesSavedPassword(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sessions.json")
	prompts := 0
	request := Request{
		AuthURL:     testPasswordPromptAuthURL,
		Credentials: auth.Credentials{Email: "user@example.test"},
		Store:       session.NewStore(path), Transport: passwordPromptTransport(),
		PromptPassword: func(string) (string, error) {
			prompts++
			return "accepted-password", nil
		},
	}
	if _, err := Execute(context.Background(), request); err != nil {
		t.Fatal(err)
	}
	stored, found, err := session.NewStore(path).Load("user@example.test")
	if err != nil || !found || stored.Password != "accepted-password" {
		t.Fatal("accepted password cannot be reused after reopening the store")
	}
	request.Credentials.Password = stored.Password
	if _, err := Execute(context.Background(), request); err != nil {
		t.Fatal(err)
	}
	if prompts != 1 {
		t.Fatalf("password prompted %d times across two successful logins", prompts)
	}
}

func TestLoginWithoutPasswordChallengeDoesNotPrompt(t *testing.T) {
	transport := &fakeBridgeTripper{responses: map[string]mockResp{
		"/oauth/authorize": {status: http.StatusFound, location: "http://localhost:1455/auth/callback?code=authorization-code&state=test"},
	}}
	_, err := Execute(context.Background(), Request{
		AuthURL: testPasswordPromptAuthURL, Transport: transport,
		PromptPassword: func(string) (string, error) {
			t.Fatal("prompted without a password challenge")
			return "", nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
}

const testPasswordPromptAuthURL = "https://auth.openai.com/oauth/authorize?response_type=code&client_id=test&redirect_uri=http://localhost:1455/auth/callback&state=test"

func passwordPromptTransport() *fakeBridgeTripper {
	return &fakeBridgeTripper{responses: map[string]mockResp{
		"/oauth/authorize":              {status: http.StatusFound, location: "https://auth.openai.com/log-in/password"},
		"/log-in/password":              {status: http.StatusOK, body: "password"},
		"/sentinel/req":                 {status: http.StatusOK, body: `{"token":"sentinel","proofofwork":{"required":false}}`},
		"/api/accounts/password/verify": {status: http.StatusOK, body: `{"continue_url":"http://localhost:1455/auth/callback?code=authorization-code&state=test"}`},
	}}
}
