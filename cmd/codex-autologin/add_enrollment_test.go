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
		args            []string
		want2FA         bool
		wantAddPassword bool
	}{
		{[]string{"user@example.test"}, false, false},
		{[]string{"--enable-2fa", "user@example.test"}, true, false},
		{[]string{"--add-password", "user@example.test"}, false, true},
		{[]string{"--enable-2fa=false", "--add-password=false", "user@example.test"}, false, false},
	} {
		opts, _, err := parseAddOptions(tc.args)
		if err != nil || opts.enable2FA != tc.want2FA || opts.addPassword != tc.wantAddPassword {
			t.Errorf("parseAddOptions(%v) = 2FA %v, password %v, error %v; want %v, %v", tc.args, opts.enable2FA, opts.addPassword, err, tc.want2FA, tc.wantAddPassword)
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
	if strings.HasSuffix(req.URL.Path, "/backend-api/sentinel/req") {
		body = `{"token":"sentinel-token","proofofwork":{"required":false}}`
	}
	if strings.HasSuffix(req.URL.Path, "/password/add") {
		body = `{"continue_url":"https://auth.openai.com/reset-password/success"}`
	}
	if strings.HasSuffix(req.URL.Path, "/mfa/enroll") {
		body = `{"secret":"JBSWY3DPEHPK3PXP","session_id":"test-session"}`
	}
	if transport.fail {
		response.StatusCode = http.StatusServiceUnavailable
	}
	response.Body = io.NopCloser(strings.NewReader(body))
	return response, nil
}

func TestAddPasswordRunsOnlyForPasswordlessLoginWithExplicitOptIn(t *testing.T) {
	for _, tc := range []struct {
		name             string
		addPassword      bool
		passwordless     bool
		wantPasswordCall bool
	}{
		{"default passwordless login", false, true, false},
		{"explicit passwordless login", true, true, true},
		{"existing password login", true, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := session.NewStore(filepath.Join(t.TempDir(), "sessions.json"))
			transport := &addEnrollmentTransport{}
			env := sentinel.DefaultEnvironment("https://auth.openai.com", "test-agent")
			client := auth.NewClientWithTransport(transport, env)
			account := session.Session{Email: "user@example.test", Password: "new-password", AccessToken: "test-token"}
			err := saveAddedAccount(client, store, account, addActions{
				addPassword:  tc.addPassword,
				passwordless: tc.passwordless,
			})
			if err != nil {
				t.Fatal(err)
			}
			gotPasswordCall := false
			for _, path := range transport.requests {
				gotPasswordCall = gotPasswordCall || strings.HasSuffix(path, "/password/add")
			}
			if gotPasswordCall != tc.wantPasswordCall {
				t.Fatalf("password add call = %v, want %v", gotPasswordCall, tc.wantPasswordCall)
			}
		})
	}
}

func TestAddPasswordFailureKeepsPasswordlessLogin(t *testing.T) {
	store := session.NewStore(filepath.Join(t.TempDir(), "sessions.json"))
	transport := &addEnrollmentTransport{fail: true}
	env := sentinel.DefaultEnvironment("https://auth.openai.com", "test-agent")
	client := auth.NewClientWithTransport(transport, env)
	account := session.Session{Email: "user@example.test", Password: "new-password", AccessToken: "test-token"}

	err := saveAddedAccount(client, store, account, addActions{addPassword: true, passwordless: true})
	stored, found, loadErr := store.Load(account.Email)
	if err == nil || loadErr != nil || !found || stored.AccessToken != account.AccessToken || stored.Password != "" {
		t.Fatalf("error = %v, load error = %v, found = %v, stored password = %q", err, loadErr, found, stored.Password)
	}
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
			if err := saveAddedAccount(client, store, account, addActions{enable2FA: tc.enable2FA}); err != nil {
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
	if err := saveAddedAccount(client, store, account, addActions{enable2FA: true}); err == nil {
		t.Fatal("requested enrollment failure was hidden")
	}
	stored, found, err := store.Load(account.Email)
	if err != nil || !found || stored.AccessToken != account.AccessToken || stored.TOTPSecret != "" {
		t.Fatal("failed enrollment changed or lost the saved login")
	}
}
