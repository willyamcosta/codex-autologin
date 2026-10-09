package main

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"codex-autologin/internal/session"
)

func TestServeSessionCookieNames(t *testing.T) {
	store := session.NewStore(filepath.Join(t.TempDir(), "sessions.json"))
	for _, account := range []session.Session{
		{Email: "one@example.test", CookieHeader: "__Secure-next-auth.session-token.0=old; __Secure-next-auth.session-token.2=old; other=ignored"},
		{Email: "two@example.test", CookieHeader: "__Secure-next-auth.session-token=selected; __Secure-next-auth.session-token.bad=ignored"},
	} {
		if err := store.Save(account); err != nil {
			t.Fatal(err)
		}
	}
	rec := httptest.NewRecorder()
	buildServeMux(store, "two@example.test", 8765).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8765/cookies", nil))
	want := "__Secure-next-auth.session-token,__Secure-next-auth.session-token.0,__Secure-next-auth.session-token.2"
	if got := rec.Header().Get("X-Codex-Session-Cookies"); got != want {
		t.Fatalf("session cookie names = %q, want %q", got, want)
	}
}
