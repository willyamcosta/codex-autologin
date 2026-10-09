package main

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"codex-autologin/internal/auth"
	"codex-autologin/internal/session"
)

func TestEnsureServeSessionRefreshesExpiredSession(t *testing.T) {
	store, old := serveSessionFixture(t)
	checks := 0
	check := func(_ context.Context, cookies string) (auth.SessionHealth, error) {
		checks++
		if cookies == "fresh" {
			return auth.SessionHealth{Active: true, Email: old.Email, CookieHeader: "rotated"}, nil
		}
		return auth.SessionHealth{}, nil
	}
	login := func(account session.Session) (session.Session, error) {
		return session.Session{Email: account.Email, CookieHeader: "fresh"}, nil
	}
	if err := ensureAccountSession(context.Background(), store, old, check, login); err != nil {
		t.Fatal(err)
	}
	stored, found, err := store.Load(old.Email)
	if err != nil || !found || stored.CookieHeader != "rotated" || checks != 2 {
		t.Fatalf("refreshed session not stored: found=%v checks=%d err=%v", found, checks, err)
	}
}

func TestValidateServeSessionExplainsFailure(t *testing.T) {
	store, account := serveSessionFixture(t)
	check := func(context.Context, string) (auth.SessionHealth, error) {
		return auth.SessionHealth{InactiveReason: "session refresh failed"}, nil
	}
	err := validateAndSaveAccountSession(context.Background(), store, account.Email, account, check)
	if err == nil || !strings.Contains(err.Error(), "session refresh failed") {
		t.Fatalf("expected the session failure reason, got %v", err)
	}
}

func TestEnsureServeSessionUsesActiveAccount(t *testing.T) {
	store, account := serveSessionFixture(t)
	check := func(context.Context, string) (auth.SessionHealth, error) {
		return auth.SessionHealth{Active: true, Email: account.Email}, nil
	}
	login := func(session.Session) (session.Session, error) {
		t.Fatal("active account should not require another login")
		return session.Session{}, nil
	}
	if err := ensureAccountSession(context.Background(), store, account, check, login); err != nil {
		t.Fatal(err)
	}
}

func TestEnsureServeSessionSavesRotatedCookies(t *testing.T) {
	store, account := serveSessionFixture(t)
	check := func(context.Context, string) (auth.SessionHealth, error) {
		return auth.SessionHealth{Active: true, Email: account.Email, CookieHeader: "rotated"}, nil
	}
	login := func(session.Session) (session.Session, error) {
		t.Fatal("active account should not require another login")
		return session.Session{}, nil
	}
	if err := ensureAccountSession(context.Background(), store, account, check, login); err != nil {
		t.Fatal(err)
	}
	stored, _, err := store.Load(account.Email)
	if err != nil || stored.CookieHeader != "rotated" {
		t.Fatal("rotated cookies were not stored")
	}
}

func TestEnsureServeSessionRejectsDifferentAccount(t *testing.T) {
	store, account := serveSessionFixture(t)
	check := func(context.Context, string) (auth.SessionHealth, error) {
		return auth.SessionHealth{Active: true, Email: "other@example.test"}, nil
	}
	login := func(account session.Session) (session.Session, error) {
		return session.Session{Email: account.Email, CookieHeader: "fresh"}, nil
	}
	if err := ensureAccountSession(context.Background(), store, account, check, login); err == nil {
		t.Fatal("expected an account mismatch error")
	}
	stored, _, err := store.Load(account.Email)
	if err != nil || stored.CookieHeader != account.CookieHeader {
		t.Fatal("mismatched session was stored")
	}
}

func TestEnsureServeSessionRejectsHealthErrorsAndInvalidRefresh(t *testing.T) {
	for _, tc := range []struct {
		name       string
		check      func(context.Context, string) (auth.SessionHealth, error)
		wantLogins int
	}{
		{"health error", func(context.Context, string) (auth.SessionHealth, error) {
			return auth.SessionHealth{}, errors.New("offline")
		}, 0},
		{"invalid refresh", func(context.Context, string) (auth.SessionHealth, error) { return auth.SessionHealth{}, nil }, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store, old := serveSessionFixture(t)
			logins := 0
			login := func(account session.Session) (session.Session, error) {
				logins++
				return session.Session{Email: account.Email, CookieHeader: "fresh"}, nil
			}
			if err := ensureAccountSession(context.Background(), store, old, tc.check, login); err == nil {
				t.Fatal("expected an error")
			}
			stored, _, err := store.Load(old.Email)
			if err != nil || stored.CookieHeader != old.CookieHeader || logins != tc.wantLogins {
				t.Fatalf("session changed or unexpected login count: logins=%d err=%v", logins, err)
			}
		})
	}
}

func serveSessionFixture(t *testing.T) (*session.Store, session.Session) {
	t.Helper()
	store := session.NewStore(filepath.Join(t.TempDir(), "sessions.json"))
	account := session.Session{Email: "user@example.test", CookieHeader: "expired"}
	if err := store.Save(account); err != nil {
		t.Fatal(err)
	}
	return store, account
}
