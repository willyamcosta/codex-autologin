package main

import (
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"codex-autologin/internal/auth"
	"codex-autologin/internal/sentinel"
	"codex-autologin/internal/session"
)

func TestStatusDoesNotClaimInactiveSessionIsHealthy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "stdout")
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	original := os.Stdout
	os.Stdout = file
	defer func() { os.Stdout = original }()
	printHealthyStatus("user@example.test", auth.SessionHealth{}, false)
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "Active") {
		t.Fatal("status reported an unverified session as active")
	}
}

type statusCLITransport struct {
	status int
}

func (transport statusCLITransport) RoundTrip(req *http.Request) (*http.Response, error) {
	header := make(http.Header)
	header.Set("Set-Cookie", "session=rotated; Path=/")
	return &http.Response{
		StatusCode: transport.status,
		Header:     header,
		Body:       io.NopCloser(strings.NewReader(`{"user":{"email":"user@example.test"},"accessToken":"test-token"}`)),
	}, nil
}

func TestStoredAccountHealthPreservesCookieRotation(t *testing.T) {
	store, account := serveSessionFixture(t)
	client := auth.NewClientWithTransport(statusCLITransport{status: http.StatusOK}, sentinel.Environment{})
	health, err := storedAccountHealth(context.Background(), store, account, client)
	if err != nil || !health.Active {
		t.Fatalf("health error %v; active %v", err, health.Active)
	}
	stored, found, err := store.Load(account.Email)
	if err != nil || !found || !strings.Contains(stored.CookieHeader, "session=rotated") {
		t.Fatal("status check did not save the refreshed cookies")
	}
}

func TestStoredAccountHealthDoesNotReloginOnServerFailure(t *testing.T) {
	store, account := serveSessionFixture(t)
	client := auth.NewClientWithTransport(statusCLITransport{status: http.StatusServiceUnavailable}, sentinel.Environment{})
	_, err := storedAccountHealth(context.Background(), store, account, client)
	if err == nil {
		t.Fatal("status check hid the server failure")
	}
}

func TestAccountSessionReportsPersistenceFailure(t *testing.T) {
	parent := filepath.Join(t.TempDir(), "parent")
	if err := os.WriteFile(parent, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	store := session.NewStore(filepath.Join(parent, "sessions.json"))
	account := session.Session{Email: "user@example.test", CookieHeader: "old"}
	check := func(context.Context, string) (auth.SessionHealth, error) {
		return auth.SessionHealth{Active: true, Email: account.Email}, nil
	}
	login := func(session.Session) (session.Session, error) {
		t.Fatal("healthy session should not trigger login")
		return session.Session{}, nil
	}
	if err := ensureAccountSession(context.Background(), store, account, check, login); err == nil {
		t.Fatal("session persistence failure was ignored")
	}
}
