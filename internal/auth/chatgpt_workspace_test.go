package auth

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"testing"
)

func TestCompleteChatGPTSessionSelectsWorkspace(t *testing.T) {
	for _, cookie := range []bool{true, false} {
		t.Run(map[bool]string{true: "cookie", false: "session selection"}[cookie], func(t *testing.T) {
			testChatGPTWorkspaceSelection(t, cookie)
		})
	}
}

func testChatGPTWorkspaceSelection(t *testing.T, useCookie bool) {
	t.Helper()
	selected := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/workspace":
			_, _ = w.Write([]byte("choose workspace"))
		case "/api/accounts/workspace/select":
			selected = true
			_, _ = w.Write([]byte(`{"continue_url":"/finished"}`))
		case "/api/accounts/session/select":
			_, _ = w.Write([]byte(`{"oai-client-auth-session":{"workspaces":[{"id":"workspace-test","kind":"personal"}]}}`))
		case "/finished":
			if !selected {
				t.Error("workspace was not selected")
			}
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
		}
	}))
	defer server.Close()
	jar, _ := cookiejar.New(nil)
	flow := &loginFlow{jar: jar, http: &http.Client{Jar: jar}, endpoints: endpointSet{Auth: server.URL, Chat: server.URL}}
	data := base64.RawURLEncoding.EncodeToString([]byte(`{"workspaces":[{"id":"workspace-test","kind":"personal"}]}`))
	if useCookie {
		if err := (&Client{jar: jar}).PopulateCookies(server.URL, "oai-client-auth-session="+data); err != nil {
			t.Fatal(err)
		}
	}
	if err := flow.completeChatGPTSession(context.Background(), server.URL+"/workspace"); err != nil {
		t.Fatal(err)
	}
	if !selected {
		t.Fatal("workspace selection was skipped")
	}
}
