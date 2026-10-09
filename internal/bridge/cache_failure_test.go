package bridge

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"codex-autologin/internal/auth"
	"codex-autologin/internal/session"
)

func TestExecuteReportsSessionStoreErrors(t *testing.T) {
	for _, failOnSave := range []bool{false, true} {
		t.Run(map[bool]string{false: "load", true: "save"}[failOnSave], func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "sessions.json")
			corrupt := func() {
				if err := os.WriteFile(path, []byte("invalid"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if !failOnSave {
				corrupt()
			}
			transport := cookieScopeTransport(func(req *http.Request) (*http.Response, error) {
				if failOnSave && req.URL.Host == "chatgpt.com" {
					corrupt()
				}
				return cookieScopeResponse(req), nil
			})
			_, err := Execute(context.Background(), Request{
				AuthURL:     "https://auth.openai.com/oauth/authorize?response_type=code&client_id=test&redirect_uri=http://localhost:1455/auth/callback&state=test-state",
				Credentials: auth.Credentials{Email: "user@example.test"}, Store: session.NewStore(path), Transport: transport,
			})
			if err == nil {
				t.Fatal("session store error was hidden")
			}
		})
	}
}
