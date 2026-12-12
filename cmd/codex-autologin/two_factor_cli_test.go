package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"codex-autologin/internal/auth"
	"codex-autologin/internal/session"
)

func TestTwoFactorCLIHelper(t *testing.T) {
	if os.Getenv("CODEX_TWO_FACTOR_HELPER") != "1" {
		return
	}
	os.Args = []string{"codex-autologin", "--session-file", os.Getenv("CODEX_TEST_STORE"), "--email", "user@example.test", "--proxy", os.Getenv("CODEX_TEST_PROXY"), "--insecure", os.Getenv("CODEX_TEST_AUTH_URL")}
	main()
	os.Exit(0)
}

func TestTwoFactorCLIPrompt(t *testing.T) {
	for _, tc := range []struct {
		name, input, secret string
		accepted            bool
	}{
		{name: "accepted code", input: "123456\n", accepted: true},
		{name: "input ended"},
		{name: "rejected code", input: "654321\n"},
		{name: "secret", input: "JBSWY3DPEHPK3PXP\n", secret: "JBSWY3DPEHPK3PXP", accepted: true},
		{name: "secret link", input: "otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP\n", secret: "otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP", accepted: true},
		{name: "invalid secret", input: "invalid-input!\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkTwoFactorCLI(t, tc.input, tc.secret, tc.accepted)
		})
	}
}

func checkTwoFactorCLI(t *testing.T, input, secret string, wantSuccess bool) {
	t.Helper()
	dir := t.TempDir()
	var notified atomic.Bool
	listener := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		notified.Store(true)
	}))
	t.Cleanup(listener.Close)
	callback := listener.URL + "/auth/callback?code=test-code&state=test-state"
	proxy := startTwoFactorTestProxy(t, twoFactorTestHandler(callback, secret))
	authURL := "https://auth.openai.com/oauth/authorize?response_type=code&client_id=test&state=test-state&redirect_uri=" + url.QueryEscape(listener.URL+"/auth/callback")
	output, err := runTwoFactorCLI(t, dir, proxy, authURL, input)
	if !strings.Contains(output, "2FA code or secret: ") || (err == nil) != wantSuccess || notified.Load() != wantSuccess {
		t.Fatalf("unexpected command result: error %v, callback %v, output %q", err, notified.Load(), output)
	}
	stored, found, loadErr := session.NewStore(filepath.Join(dir, "sessions.json")).Load("user@example.test")
	if loadErr != nil || found != wantSuccess {
		t.Fatalf("saved login %v, error %v", found, loadErr)
	}
	if wantSuccess && stored.TOTPSecret != secret {
		t.Fatal("successful login did not save the entered secret")
	}
	if secret != "" {
		if strings.Contains(output, secret) {
			t.Fatal("secret appeared in command output")
		}
		notified.Store(false)
		output, err = runTwoFactorCLI(t, dir, proxy, authURL, "")
		if err != nil || strings.Contains(output, "2FA code or secret: ") || !notified.Load() {
			t.Fatalf("saved secret was not reused: %v, output %q", err, output)
		}
	}
}

func runTwoFactorCLI(t *testing.T, dir, proxy, authURL, input string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestTwoFactorCLIHelper$")
	cmd.Dir = dir
	cmd.Env = []string{"CODEX_TWO_FACTOR_HELPER=1", "CODEX_TEST_STORE=" + filepath.Join(dir, "sessions.json"), "CODEX_TEST_PROXY=" + proxy, "CODEX_TEST_AUTH_URL=" + authURL, "XDG_CONFIG_HOME=" + dir}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.Stdin = strings.NewReader(input)
	output, err := cmd.CombinedOutput()
	return string(output), err
}

func twoFactorTestHandler(callback, secret string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/oauth/authorize":
			http.Redirect(w, r, "https://auth.openai.com/mfa-challenge/test-factor", http.StatusFound)
		case "/mfa-challenge/test-factor":
			_, _ = w.Write([]byte("{}"))
		case "/api/accounts/mfa/verify":
			answerTwoFactorTest(w, r, callback, secret)
		case "/api/auth/session":
			_, _ = w.Write([]byte(`{"accessToken":"test-token"}`))
		default:
			http.Error(w, "unexpected test request", http.StatusNotFound)
		}
	})
}

func answerTwoFactorTest(w http.ResponseWriter, r *http.Request, callback, secret string) {
	var submitted struct {
		Code string `json:"code"`
	}
	if json.NewDecoder(r.Body).Decode(&submitted) != nil || !validTwoFactorTestCode(submitted.Code, secret) {
		http.Error(w, "invalid test code", http.StatusUnauthorized)
		return
	}
	_, _ = fmt.Fprintf(w, `{"continue_url":%q}`, callback)
}

func validTwoFactorTestCode(code, secret string) bool {
	if secret == "" {
		return code == "123456"
	}
	cfg, err := auth.ParseTOTP(secret)
	if err != nil {
		return false
	}
	for _, offset := range []time.Duration{-30 * time.Second, 0, 30 * time.Second} {
		if code == cfg.CodeAt(time.Now().Add(offset)) {
			return true
		}
	}
	return false
}
