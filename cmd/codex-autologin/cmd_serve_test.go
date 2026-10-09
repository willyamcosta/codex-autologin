package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"codex-autologin/internal/session"
)

func TestParseBrowserCookies(t *testing.T) {
	header := "__Secure-next-auth.session-token.0=part0; __cf_bm=ignored; _cfuvid=ignored; oai-did=abc=123==; invalid; ; token=xyz"
	cookies := ParseBrowserCookies(header)
	if len(cookies) != 3 {
		t.Fatalf("expected 3 cookies, got %d", len(cookies))
	}
	if cookies[0].Name != "__Secure-next-auth.session-token.0" || cookies[0].Value != "part0" {
		t.Errorf("cookie 0 mismatch: %+v", cookies[0])
	}
	if cookies[1].Name != "oai-did" || cookies[1].Value != "abc=123==" {
		t.Errorf("cookie 1 mismatch: %+v", cookies[1])
	}
	if cookies[2].Name != "token" || cookies[2].Value != "xyz" {
		t.Errorf("cookie 2 mismatch: %+v", cookies[2])
	}
	for _, c := range cookies {
		if !c.Secure || !c.HTTPOnly || c.Domain != "chatgpt.com" || c.Path != "/" {
			t.Errorf("expected secure httpOnly cookie attributes, got: %+v", c)
		}
	}
}

func TestServeMuxCookiesEndpoint(t *testing.T) {
	tempDir := t.TempDir()
	storePath := filepath.Join(tempDir, "sessions.json")
	store := session.NewStore(storePath)
	err := store.Save(session.Session{
		Email:        "user@example.test",
		CookieHeader: "__Secure-next-auth.session-token.0=testtoken; oai-did=dev123",
	})
	if err != nil {
		t.Fatalf("failed to save session: %v", err)
	}

	handler := buildServeMux(store, "user@example.test", 8765)

	t.Run("GET /cookies success", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8765/cookies", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected status 200, got %d", rec.Code)
		}
		if got := rec.Header().Get("X-Codex-Account"); got != "user@example.test" {
			t.Errorf("account header = %q, want selected account", got)
		}
		var cookies []BrowserCookie
		if err := json.Unmarshal(rec.Body.Bytes(), &cookies); err != nil {
			t.Fatalf("failed to decode cookies json: %v", err)
		}
		if len(cookies) != 2 {
			t.Fatalf("expected 2 cookies, got %d", len(cookies))
		}
	})

	t.Run("cross-origin websites cannot read cookies", func(t *testing.T) {
		for _, method := range []string{http.MethodGet, http.MethodOptions} {
			req := httptest.NewRequest(method, "http://127.0.0.1:8765/cookies", nil)
			req.Header.Set("Origin", "https://untrusted.example.test")
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "" {
				t.Errorf("%s exposed cookies to origin %q", method, got)
			}
		}
	})

	t.Run("GET /cookies unknown account", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8765/cookies?email=unknown@test.com", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusNotFound {
			t.Fatalf("expected status 404, got %d", rec.Code)
		}
	})

	t.Run("OPTIONS /cookies", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodOptions, "http://127.0.0.1:8765/cookies", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusNoContent {
			t.Fatalf("expected status 204, got %d", rec.Code)
		}
	})

	t.Run("GET /userscript.user.js", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8765/userscript.user.js", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected status 200, got %d", rec.Code)
		}
		if !strings.Contains(rec.Header().Get("content-type"), "application/javascript") {
			t.Errorf("expected javascript content-type, got %s", rec.Header().Get("content-type"))
		}
		body := rec.Body.String()
		if !strings.Contains(body, "127.0.0.1:8765/cookies") {
			t.Error("userscript missing server url with port")
		}
	})

	t.Run("GET /health", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8765/health", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected status 200, got %d", rec.Code)
		}
	})
}

func TestRenderUserscript(t *testing.T) {
	port := 9001
	content := renderUserscript(port)
	if !strings.Contains(content, "// ==UserScript==") {
		t.Error("missing userscript header")
	}
	if !strings.Contains(content, "@grant        GM_cookie") {
		t.Error("missing GM_cookie grant")
	}
	if !strings.Contains(content, strconv.Itoa(port)) {
		t.Error("missing port in rendered userscript")
	}
}

func TestLoadServeSessionMultipleAccounts(t *testing.T) {
	tempDir := t.TempDir()
	storePath := filepath.Join(tempDir, "sessions.json")
	store := session.NewStore(storePath)

	_ = store.Save(session.Session{
		Email:        "first@example.test",
		CookieHeader: "c=1",
	})
	_ = store.Save(session.Session{
		Email:        "second@example.test",
		CookieHeader: "c=2",
	})

	_, _, err := loadServeSession(store, "")
	if !errors.Is(err, session.ErrMultipleAccounts) {
		t.Fatalf("expected multiple accounts error, got %v", err)
	}

	specific, found, err := loadServeSession(store, "first@example.test")
	if err != nil || !found || specific.Email != "first@example.test" {
		t.Errorf("failed to load specific email: %v", err)
	}
}

func TestChooseServeAccount(t *testing.T) {
	store := session.NewStore(filepath.Join(t.TempDir(), "sessions.json"))
	for _, email := range []string{"first@example.test", "second@example.test"} {
		if err := store.Save(session.Session{Email: email}); err != nil {
			t.Fatal(err)
		}
	}
	email, err := chooseServeAccount(store, "", func(accounts []session.Session) string {
		return accounts[1].Email
	})
	if err != nil || email != "second@example.test" {
		t.Fatalf("selection = %q, %v", email, err)
	}
}

func TestServeAccountMatching(t *testing.T) {
	store := session.NewStore(filepath.Join(t.TempDir(), "sessions.json"))
	for _, email := range []string{"sam@example.test", "sam.other@example.test", "other@example.test"} {
		if err := store.Save(session.Session{Email: email, CookieHeader: "session=value"}); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		query  string
		status int
		email  string
	}{
		{"sam@example.test", http.StatusOK, "sam@example.test"},
		{"SAM.OTHER", http.StatusOK, "sam.other@example.test"},
		{"sam", http.StatusConflict, ""},
		{"missing", http.StatusNotFound, ""},
	} {
		t.Run(tc.query, func(t *testing.T) {
			rec := httptest.NewRecorder()
			buildServeMux(store, tc.query, 8765).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8765/cookies", nil))
			if rec.Code != tc.status || rec.Header().Get("X-Codex-Account") != tc.email {
				t.Fatalf("status %d, account %q; want %d, %q", rec.Code, rec.Header().Get("X-Codex-Account"), tc.status, tc.email)
			}
		})
	}
}

func TestServeCookieErrors(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sessions.json")
	store := session.NewStore(path)
	if err := store.Save(session.Session{Email: "user@example.test"}); err != nil {
		t.Fatal(err)
	}
	handler := buildServeMux(store, "user@example.test", 8765)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8765/cookies", nil))
	if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), "no saved session") {
		t.Fatalf("empty session: status %d, body %q", rec.Code, rec.Body.String())
	}
	if err := os.WriteFile(path, []byte("invalid"), 0o600); err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8765/cookies", nil))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("broken store: status %d", rec.Code)
	}
}

func TestServePickerRetriesInvalidChoice(t *testing.T) {
	accounts := []session.Session{{Email: "first@example.test"}, {Email: "second@example.test"}}
	var output strings.Builder
	got := promptServeAccount(accounts, strings.NewReader("x\n3\n2\n"), &output)
	if got != "second@example.test" {
		t.Fatalf("selection %q, output %q", got, output.String())
	}
}
