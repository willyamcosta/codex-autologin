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
	for _, input := range []string{"123456\n", "", "654321\n"} {
		t.Run(map[string]string{"123456\n": "accepted", "": "input ended", "654321\n": "rejected"}[input], func(t *testing.T) {
			checkTwoFactorCLI(t, input)
		})
	}
}

func checkTwoFactorCLI(t *testing.T, input string) {
	t.Helper()
	dir := t.TempDir()
	var notified atomic.Bool
	listener := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		notified.Store(true)
	}))
	t.Cleanup(listener.Close)
	callback := listener.URL + "/auth/callback?code=test-code&state=test-state"
	proxy := startTwoFactorTestProxy(t, twoFactorTestHandler(callback))
	authURL := "https://auth.openai.com/oauth/authorize?response_type=code&client_id=test&state=test-state&redirect_uri=" + url.QueryEscape(listener.URL+"/auth/callback")
	output, err := runTwoFactorCLI(t, dir, proxy, authURL, input)
	wantSuccess := input == "123456\n"
	if !strings.Contains(output, "2FA code: ") || (err == nil) != wantSuccess || notified.Load() != wantSuccess {
		t.Fatalf("unexpected command result: error %v, callback %v, output %q", err, notified.Load(), output)
	}
	_, found, loadErr := session.NewStore(filepath.Join(dir, "sessions.json")).Load("user@example.test")
	if loadErr != nil || found != wantSuccess {
		t.Fatalf("saved login %v, error %v", found, loadErr)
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

func twoFactorTestHandler(callback string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/oauth/authorize":
			http.Redirect(w, r, "https://auth.openai.com/mfa-challenge/test-factor", http.StatusFound)
		case "/mfa-challenge/test-factor":
			_, _ = w.Write([]byte("{}"))
		case "/api/accounts/mfa/verify":
			answerTwoFactorTest(w, r, callback)
		case "/api/auth/session":
			_, _ = w.Write([]byte(`{"accessToken":"test-token"}`))
		default:
			http.Error(w, "unexpected test request", http.StatusNotFound)
		}
	})
}

func answerTwoFactorTest(w http.ResponseWriter, r *http.Request, callback string) {
	var submitted struct {
		Code string `json:"code"`
	}
	if json.NewDecoder(r.Body).Decode(&submitted) != nil || submitted.Code != "123456" {
		http.Error(w, "invalid test code", http.StatusUnauthorized)
		return
	}
	_, _ = fmt.Fprintf(w, `{"continue_url":%q}`, callback)
}
