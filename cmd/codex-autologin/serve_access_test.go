package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"codex-autologin/internal/session"
)

func TestCookieServerRejectsUntrustedRequests(t *testing.T) {
	store := session.NewStore(filepath.Join(t.TempDir(), "sessions.json"))
	if err := store.Save(session.Session{Email: "user@example.test", CookieHeader: "session=private-cookie"}); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(buildServeMux(store, "user@example.test", 8765))
	defer server.Close()
	for _, tc := range []struct {
		host   string
		origin string
		status int
	}{
		{"", "", http.StatusOK},
		{"localhost:8765", "", http.StatusOK},
		{"rebind.example.test:8765", "", http.StatusForbidden},
		{"", "https://example.test", http.StatusForbidden},
		{"", "null", http.StatusForbidden},
	} {
		t.Run(tc.host+tc.origin, func(t *testing.T) {
			req, err := http.NewRequest(http.MethodGet, server.URL+"/cookies", nil)
			if err != nil {
				t.Fatal(err)
			}
			if tc.host != "" {
				req.Host = tc.host
			}
			req.Header.Set("Origin", tc.origin)
			resp, err := server.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = resp.Body.Close() }()
			body, err := io.ReadAll(resp.Body)
			if err != nil || resp.StatusCode != tc.status {
				t.Fatalf("HTTP %d, error %v; want HTTP %d", resp.StatusCode, err, tc.status)
			}
			if tc.status != http.StatusOK && strings.Contains(string(body), "private-cookie") {
				t.Fatal("rejected request received session cookies")
			}
		})
	}
}
