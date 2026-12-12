package bridge

import (
	"context"
	"errors"
	"net/http"
	"path/filepath"
	"testing"

	"codex-autologin/internal/auth"
	"codex-autologin/internal/session"
)

func TestTwoFactorPromptDuringCodexLogin(t *testing.T) {
	for _, tc := range []struct {
		name       string
		secret     string
		code       string
		input      string
		cancel     bool
		status     int
		wantPrompt bool
		wantError  bool
	}{
		{name: "ask for missing code", input: "123456", status: http.StatusOK, wantPrompt: true},
		{name: "saved secret", secret: "JBSWY3DPEHPK3PXP", status: http.StatusOK},
		{name: "supplied code", code: "123456", status: http.StatusOK},
		{name: "empty input", status: http.StatusOK, wantPrompt: true, wantError: true},
		{name: "cancelled input", cancel: true, status: http.StatusOK, wantPrompt: true, wantError: true},
		{name: "rejected code", input: "123456", status: http.StatusUnauthorized, wantPrompt: true, wantError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkTwoFactorPrompt(t, tc.secret, tc.code, tc.input, tc.cancel, tc.status, tc.wantPrompt, tc.wantError)
		})
	}
}

func checkTwoFactorPrompt(t *testing.T, secret, code, input string, cancel bool, status int, wantPrompt, wantError bool) {
	t.Helper()
	store := session.NewStore(filepath.Join(t.TempDir(), "sessions.json"))
	prompts := 0
	result, err := Execute(context.Background(), Request{
		AuthURL: testPasswordPromptAuthURL, Store: store, Transport: twoFactorPromptTransport(status),
		Credentials: auth.Credentials{Email: "user@example.test", TOTPSecret: secret, Code: code},
		PromptTOTP: func(string) (string, error) {
			prompts++
			if cancel {
				return "", errors.New("input cancelled")
			}
			return input, nil
		},
	})
	if (err != nil) != wantError || (prompts == 1) != wantPrompt {
		t.Fatalf("login error %v, prompts %d; expected error %v, prompt %v", err, prompts, wantError, wantPrompt)
	}
	stored, found, loadErr := store.Load("user@example.test")
	if loadErr != nil || found == wantError {
		t.Fatalf("stored login %v, load error %v", found, loadErr)
	}
	if !wantError && (result.Code != "authorization-code" || stored.TOTPSecret != secret) {
		t.Fatal("login did not finish with the correct saved secret")
	}
}

func twoFactorPromptTransport(status int) *fakeBridgeTripper {
	return &fakeBridgeTripper{responses: map[string]mockResp{
		"/oauth/authorize":           {status: http.StatusFound, location: "https://auth.openai.com/mfa-challenge/test-factor"},
		"/mfa-challenge/test-factor": {status: http.StatusOK},
		"/api/accounts/mfa/verify":   {status: status, body: `{"continue_url":"http://localhost:1455/auth/callback?code=authorization-code&state=test"}`},
	}}
}
