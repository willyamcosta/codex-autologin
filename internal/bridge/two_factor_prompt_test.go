package bridge

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"codex-autologin/internal/auth"
	"codex-autologin/internal/session"
)

type twoFactorPromptCase struct {
	name       string
	secret     string
	code       string
	input      string
	cancel     bool
	status     int
	wantPrompt bool
	wantError  bool
	wantSecret string
}

func TestTwoFactorPromptDuringCodexLogin(t *testing.T) {
	for _, tc := range []twoFactorPromptCase{
		{name: "ask for missing code", input: "123456", status: http.StatusOK, wantPrompt: true},
		{name: "saved secret", secret: "JBSWY3DPEHPK3PXP", status: http.StatusOK},
		{name: "supplied code", code: "123456", status: http.StatusOK},
		{name: "empty input", status: http.StatusOK, wantPrompt: true, wantError: true},
		{name: "cancelled input", cancel: true, status: http.StatusOK, wantPrompt: true, wantError: true},
		{name: "rejected code", input: "123456", status: http.StatusUnauthorized, wantPrompt: true, wantError: true},
		{name: "entered secret", input: "JBSWY3DPEHPK3PXP", wantSecret: "JBSWY3DPEHPK3PXP", status: http.StatusOK, wantPrompt: true},
		{name: "entered secret link", input: "otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP", wantSecret: "otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP", status: http.StatusOK, wantPrompt: true},
		{name: "rejected secret", input: "JBSWY3DPEHPK3PXP", status: http.StatusUnauthorized, wantPrompt: true, wantError: true},
		{name: "invalid secret", input: "invalid-input!", status: http.StatusOK, wantPrompt: true, wantError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkTwoFactorPrompt(t, tc)
		})
	}
}

func checkTwoFactorPrompt(t *testing.T, tc twoFactorPromptCase) {
	t.Helper()
	store := session.NewStore(filepath.Join(t.TempDir(), "sessions.json"))
	prompts := 0
	result, err := Execute(context.Background(), Request{
		AuthURL: testPasswordPromptAuthURL, Store: store, Transport: twoFactorPromptTransport(tc.status),
		Credentials: auth.Credentials{Email: "user@example.test", TOTPSecret: tc.secret, Code: tc.code},
		PromptTOTP: func(string) (string, error) {
			prompts++
			if tc.cancel {
				return "", errors.New("input cancelled")
			}
			return tc.input, nil
		},
	})
	if (err != nil) != tc.wantError || (prompts == 1) != tc.wantPrompt {
		t.Fatalf("login error %v, prompts %d; expected error %v, prompt %v", err, prompts, tc.wantError, tc.wantPrompt)
	}
	stored, found, loadErr := store.Load("user@example.test")
	if loadErr != nil || found == tc.wantError {
		t.Fatalf("stored login %v, load error %v", found, loadErr)
	}
	expectedSecret := tc.secret
	if tc.wantSecret != "" {
		expectedSecret = tc.wantSecret
	}
	if !tc.wantError && (result.Code != "authorization-code" || stored.TOTPSecret != expectedSecret) {
		t.Fatal("login did not finish with the correct saved secret")
	}
}

func twoFactorPromptTransport(status int) http.RoundTripper {
	return twoFactorVerificationTransport{next: &fakeBridgeTripper{responses: map[string]mockResp{
		"/oauth/authorize":           {status: http.StatusFound, location: "https://auth.openai.com/mfa-challenge/test-factor"},
		"/mfa-challenge/test-factor": {status: http.StatusOK},
		"/api/accounts/mfa/verify":   {status: status, body: `{"continue_url":"http://localhost:1455/auth/callback?code=authorization-code&state=test"}`},
	}}}
}

type twoFactorVerificationTransport struct {
	next http.RoundTripper
}

func (transport twoFactorVerificationTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Path == "/api/accounts/mfa/verify" {
		var submitted struct {
			Code string `json:"code"`
		}
		if json.NewDecoder(req.Body).Decode(&submitted) != nil || len(submitted.Code) < 6 || len(submitted.Code) > 8 || strings.Trim(submitted.Code, "0123456789") != "" {
			return nil, errors.New("test server only accepts numeric 2FA codes")
		}
	}
	return transport.next.RoundTrip(req)
}
