package auth

import (
	"context"
	"encoding/base64"
	"net/http"
	"strings"
	"testing"
)

func TestEmailLoginCompletesWorkspaceSelection(t *testing.T) {
	for _, authURL := range []string{"", testAuthURL} {
		t.Run(map[bool]string{true: "account setup", false: "oauth"}[authURL == ""], func(t *testing.T) {
			client := testAuthClient(workspaceEmailLoginExchanges(authURL))
			flow, outcome, err := client.Start(context.Background(), authURL, Credentials{Email: "user@example.test", AddPassword: true})
			if err != nil || outcome.Challenge == nil || outcome.Challenge.Kind != ChallengeEmailOTP {
				t.Fatalf("email challenge not reached: %v", err)
			}
			outcome, err = flow.Resume(context.Background(), ChallengeResponse{Code: "123456"})
			if err != nil || !outcome.Completed() || outcome.Session.AccessToken != "session-token" {
				t.Fatalf("workspace login did not complete: %v", err)
			}
			if len(client.transport.(*fakeRoundTripper).exchanges) != 0 {
				t.Fatal("workspace login skipped required requests")
			}
		})
	}
}

func TestWorkspaceHandoffDoesNotLoop(t *testing.T) {
	exchanges := workspaceEmailLoginExchanges(testAuthURL)
	for i := range exchanges {
		if exchanges[i].path == "/oauth/authorize" && exchanges[i].headers["Location"] != "https://auth.openai.com/email-verification" {
			exchanges[i].headers["Location"] = "https://auth.openai.com/workspace"
		}
	}
	exchanges = append(exchanges, workspaceEmailVerificationExchanges()[3:6]...)
	client := testAuthClient(exchanges)
	flow, _, err := client.Start(context.Background(), testAuthURL, Credentials{Email: "user@example.test", AddPassword: true})
	if err != nil {
		t.Fatal(err)
	}
	_, err = flow.Resume(context.Background(), ChallengeResponse{Code: "123456"})
	if err == nil || !strings.Contains(err.Error(), "repeated chatgpt session callback") {
		t.Fatalf("repeated workspace handoff was not rejected: %v", err)
	}
}

func workspaceEmailLoginExchanges(authURL string) []fakeExchange {
	initial := []fakeExchange{
		{method: http.MethodGet, path: "/auth/login", status: http.StatusOK},
		{method: http.MethodGet, path: "/api/auth/csrf", status: http.StatusOK, response: `{"csrfToken":"csrf"}`},
		{method: http.MethodPost, path: "/api/auth/signin/openai", status: http.StatusOK, response: `{"url":"https://auth.openai.com/email-verification"}`},
	}
	if authURL != "" {
		initial = []fakeExchange{{method: http.MethodGet, path: "/oauth/authorize", status: http.StatusFound, headers: map[string]string{"Location": "https://auth.openai.com/email-verification"}}}
	}
	exchanges := append(initial, workspaceEmailVerificationExchanges()...)
	if authURL != "" {
		exchanges = append(exchanges, fakeExchange{method: http.MethodGet, path: "/oauth/authorize", status: http.StatusFound, headers: map[string]string{"Location": "http://localhost:1455/auth/callback?code=authorization-code&state=state1"}})
	}
	return append(exchanges, fakeExchange{method: http.MethodGet, path: "/api/auth/session", status: http.StatusOK, response: `{"accessToken":"session-token"}`})
}

func workspaceEmailVerificationExchanges() []fakeExchange {
	cookie := base64.RawURLEncoding.EncodeToString([]byte(`{"session_id":"test-session","email":"user@example.test"}`))
	return []fakeExchange{
		{method: http.MethodGet, path: "/email-verification", status: http.StatusOK, headers: map[string]string{"Set-Cookie": "oai-client-auth-session=" + cookie + "; Path=/; Secure; HttpOnly"}},
		{method: http.MethodPost, path: "/backend-api/sentinel/req", status: http.StatusOK, response: `{"token":"sentinel","proofofwork":{"required":false}}`},
		{method: http.MethodPost, path: "/api/accounts/email-otp/validate", status: http.StatusOK, response: `{"continue_url":"https://auth.openai.com/workspace?auth_page=test"}`},
		{method: http.MethodGet, path: "/workspace", status: http.StatusOK},
		{method: http.MethodPost, path: "/api/accounts/session/select", status: http.StatusOK, response: `{"oai-client-auth-session":{"workspaces":[{"id":"workspace-test","kind":"personal"}]}}`},
		{method: http.MethodPost, path: "/api/accounts/workspace/select", status: http.StatusOK, response: `{"continue_url":"https://chatgpt.com/api/auth/callback/openai?code=chat-code&state=chat-state"}`},
		{method: http.MethodGet, path: "/api/auth/callback/openai", status: http.StatusFound, headers: map[string]string{"Location": "https://chatgpt.com/"}},
		{method: http.MethodGet, path: "https://chatgpt.com/", status: http.StatusOK},
	}
}
