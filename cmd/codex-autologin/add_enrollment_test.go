package main

import (
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"codex-autologin/internal/auth"
	"codex-autologin/internal/sentinel"
	"codex-autologin/internal/session"
)

func TestAddEnrollmentFlag(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want bool
	}{
		{[]string{"user@example.test"}, false},
		{[]string{"--enable-2fa", "user@example.test"}, true},
		{[]string{"--enable-2fa=false", "user@example.test"}, false},
	} {
		opts, _, err := parseAddOptions(tc.args)
		if err != nil || opts.enable2FA != tc.want {
			t.Errorf("parseAddOptions(%v): opt-in %v, error %v; want %v", tc.args, opts.enable2FA, err, tc.want)
		}
	}
}

type addEnrollmentTransport struct {
	requests []string
	fail     bool
}

func (transport *addEnrollmentTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	transport.requests = append(transport.requests, req.URL.Path)
	response := &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Request: req}
	body := `{"success":true,"recovery_codes":["test-recovery-code"]}`
	if strings.HasSuffix(req.URL.Path, "/mfa/enroll") {
		body = `{"secret":"JBSWY3DPEHPK3PXP","session_id":"test-session"}`
	}
	if transport.fail {
		response.StatusCode = http.StatusServiceUnavailable
	}
	response.Body = io.NopCloser(strings.NewReader(body))
	return response, nil
}

func TestAddEnrollsOnlyWithExplicitOptIn(t *testing.T) {
	for _, tc := range []struct {
		name       string
		enable2FA  bool
		secret     string
		wantCalls  int
		wantSecret string
	}{
		{"default", false, "", 0, ""},
		{"explicit opt-in", true, "", 2, "JBSWY3DPEHPK3PXP"},
		{"existing secret", true, "existing-secret", 0, "existing-secret"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := session.NewStore(filepath.Join(t.TempDir(), "sessions.json"))
			transport := &addEnrollmentTransport{}
			client := auth.NewClientWithTransport(transport, sentinel.Environment{})
			account := session.Session{Email: "user@example.test", AccessToken: "test-token", TOTPSecret: tc.secret}
			if err := saveAddedAccount(client, store, account, tc.enable2FA); err != nil {
				t.Fatal(err)
			}
			stored, found, err := store.Load(account.Email)
			if err != nil || !found || stored.TOTPSecret != tc.wantSecret || len(transport.requests) != tc.wantCalls {
				t.Fatalf("account saved %v, error %v, enrollment requests %d; want %d", found, err, len(transport.requests), tc.wantCalls)
			}
		})
	}
}

func TestRequestedEnrollmentFailureKeepsSavedLogin(t *testing.T) {
	store := session.NewStore(filepath.Join(t.TempDir(), "sessions.json"))
	transport := &addEnrollmentTransport{fail: true}
	client := auth.NewClientWithTransport(transport, sentinel.Environment{})
	account := session.Session{Email: "user@example.test", AccessToken: "test-token"}
	if err := saveAddedAccount(client, store, account, true); err == nil {
		t.Fatal("requested enrollment failure was hidden")
	}
	stored, found, err := store.Load(account.Email)
	if err != nil || !found || stored.AccessToken != account.AccessToken || stored.TOTPSecret != "" {
		t.Fatal("failed enrollment changed or lost the saved login")
	}
}
