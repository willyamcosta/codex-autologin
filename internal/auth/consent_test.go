package auth

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"codex-autologin/internal/sentinel"
)

func TestFlowChooseAccountDirectCallback(t *testing.T) {
	exchanges := []fakeExchange{
		{
			method: http.MethodGet, path: "/oauth/authorize", status: http.StatusFound,
			headers: map[string]string{"Location": "https://auth.openai.com/choose-an-account"},
		},
		{
			method: http.MethodGet, path: "/choose-an-account", status: http.StatusOK,
			response: `<html><script>["unified_sessions",["id","us_direct_session"]]</script></html>`,
		},
		{
			method: http.MethodPost, path: "/api/accounts/session/select", status: http.StatusOK,
			response: `{"continue_url":"http://localhost:1455/auth/callback?code=direct_code_123&state=state1"}`,
		},
	}

	client := testAuthClient(exchanges)
	ctx := context.Background()

	_, outcome, err := client.Start(ctx, testAuthURL, Credentials{})
	if err != nil {
		t.Fatalf("Start() error = %v", err)
	}
	if !outcome.Completed() {
		t.Fatalf("expected completed outcome, got challenge=%+v", outcome.Challenge)
	}
	if outcome.Code != "direct_code_123" {
		t.Errorf("Code = %q, want direct_code_123", outcome.Code)
	}
	if outcome.State != "state1" {
		t.Errorf("State = %q, want state1", outcome.State)
	}
}

func TestFlowChooseAccountConsentRedirect(t *testing.T) {
	exchanges := []fakeExchange{
		{
			method: http.MethodGet, path: "/oauth/authorize", status: http.StatusFound,
			headers: map[string]string{"Location": "https://auth.openai.com/choose-an-account"},
		},
		{
			method: http.MethodGet, path: "/choose-an-account", status: http.StatusOK,
			response: `<html><script>["unified_sessions",["id","us_consent_session"]]</script></html>`,
		},
		{
			method: http.MethodPost, path: "/api/accounts/session/select", status: http.StatusOK,
			response: `{"continue_url":"https://auth.openai.com/sign-in-with-chatgpt/codex/consent"}`,
		},
		{
			method: http.MethodGet, path: "/sign-in-with-chatgpt/codex/consent", status: http.StatusFound,
			headers: map[string]string{"Location": "http://localhost:1455/auth/callback?code=consent_code_789&state=state1"},
		},
	}

	client := testAuthClient(exchanges)
	ctx := context.Background()

	_, outcome, err := client.Start(ctx, testAuthURL, Credentials{})
	if err != nil {
		t.Fatalf("Start() error = %v", err)
	}
	if !outcome.Completed() {
		t.Fatalf("expected completed outcome, got challenge=%+v", outcome.Challenge)
	}
	if outcome.Code != "consent_code_789" {
		t.Errorf("Code = %q, want consent_code_789", outcome.Code)
	}
	if outcome.State != "state1" {
		t.Errorf("State = %q, want state1", outcome.State)
	}
}

func TestFlowChooseAccountRequiresPasswordReauth(t *testing.T) {
	exchanges := []fakeExchange{
		{
			method: http.MethodGet, path: "/oauth/authorize", status: http.StatusFound,
			headers: map[string]string{"Location": "https://auth.openai.com/choose-an-account"},
		},
		{
			method: http.MethodGet, path: "/choose-an-account", status: http.StatusOK,
			response: `<html><script>["unified_sessions",["id","us_reauth_session"]]</script></html>`,
		},
		{
			method: http.MethodPost, path: "/api/accounts/session/select", status: http.StatusOK,
			response: `{"continue_url":"https://auth.openai.com/log-in/password"}`,
		},
		{
			method: http.MethodGet, path: "/log-in/password", status: http.StatusOK,
			response: `<html>password page</html>`,
		},
		{
			method: http.MethodPost, path: "/backend-api/sentinel/req", status: http.StatusOK,
			response: `{"token":"sent-reauth","proofofwork":{"required":false}}`,
		},
		{
			method: http.MethodPost, path: "/api/accounts/password/verify", status: http.StatusOK,
			response: `{"continue_url":"https://chatgpt.com/api/auth/callback/openai?code=reauth_code"}`,
		},
		{
			method: http.MethodGet, path: "/api/auth/callback/openai", status: http.StatusFound,
			headers: map[string]string{"Location": "https://chatgpt.com/"},
		},
		{
			method: http.MethodGet, path: "https://chatgpt.com/", status: http.StatusOK,
		},
		{
			method: http.MethodGet, path: "/oauth/authorize", status: http.StatusFound,
			headers: map[string]string{"Location": "http://localhost:1455/auth/callback?code=reauth_final_code&state=state1"},
		},
	}

	client := testAuthClient(exchanges)
	ctx := context.Background()

	_, outcome, err := client.Start(ctx, testAuthURL, Credentials{
		Email:    "test@example.test",
		Password: "secret-password",
	})
	if err != nil {
		t.Fatalf("Start() error = %v", err)
	}
	if !outcome.Completed() {
		t.Fatalf("expected completed outcome, got challenge=%+v", outcome.Challenge)
	}
	if outcome.CallbackURL != "http://localhost:1455/auth/callback?code=reauth_final_code&state=state1" {
		t.Errorf("CallbackURL = %q, want http://localhost:1455/auth/callback?code=reauth_final_code&state=state1", outcome.CallbackURL)
	}
	if outcome.Code != "reauth_final_code" {
		t.Errorf("Code = %q, want reauth_final_code", outcome.Code)
	}
}

func TestFlowPromptLoginAuthorizeContinue(t *testing.T) {
	const promptLoginAuthURL = testAuthURL + "&prompt=login"
	exchanges := []fakeExchange{
		{
			method: http.MethodGet, path: "/oauth/authorize", status: http.StatusFound,
			headers: map[string]string{"Location": "https://auth.openai.com/log-in"},
		},
		{
			method: http.MethodGet, path: "/log-in", status: http.StatusOK,
			response: `<html>log-in</html>`,
		},
		{
			method: http.MethodPost, path: "/backend-api/sentinel/req", status: http.StatusOK,
			response: `{"token":"sent-cont","proofofwork":{"required":false}}`,
		},
		{
			method: http.MethodPost, path: "/api/accounts/authorize/continue", status: http.StatusOK,
			response: `{"continue_url":"https://auth.openai.com/log-in/password"}`,
		},
		{
			method: http.MethodGet, path: "/log-in/password", status: http.StatusOK,
			response: `<html>pass</html>`,
		},
		{
			method: http.MethodPost, path: "/backend-api/sentinel/req", status: http.StatusOK,
			response: `{"token":"sent-pw","proofofwork":{"required":false}}`,
		},
		{
			method: http.MethodPost, path: "/api/accounts/password/verify", status: http.StatusOK,
			response: `{"continue_url":"https://auth.openai.com/mfa-challenge/factor_abc","page":{"type":"mfa_challenge","payload":{"factor_id":"factor_abc"}}}`,
		},
		{
			method: http.MethodPost, path: "/api/accounts/mfa/verify", status: http.StatusOK,
			response: `{"continue_url":"https://auth.openai.com/choose-an-account"}`,
		},
		{
			method: http.MethodGet, path: "/choose-an-account", status: http.StatusOK,
			response: `<html><script>["unified_sessions",["id","us_oauth_session"]]</script></html>`,
		},
		{
			method: http.MethodPost, path: "/api/accounts/session/select", status: http.StatusOK,
			response: `{"continue_url":"https://auth.openai.com/sign-in-with-chatgpt/codex/consent","oai-client-auth-session":{"workspaces":[{"id":"ws_personal_123","kind":"personal"},{"id":"ws_team_456","kind":"team"}]}}`,
		},
		{
			method: http.MethodPost, path: "/api/accounts/workspace/select", status: http.StatusOK,
			response: `{"continue_url":"http://localhost:1455/auth/callback?code=oauth_direct_123&state=state1"}`,
		},
	}

	client := testAuthClient(exchanges)
	_, outcome, err := client.Start(context.Background(), promptLoginAuthURL, Credentials{
		Email:      "test@example.test",
		Password:   "secret-password",
		TOTPSecret: "JBSWY3DPEHPK3PXP",
	})
	if err != nil {
		t.Fatalf("Start() error = %v", err)
	}
	if !outcome.Completed() || outcome.Code != "oauth_direct_123" {
		t.Fatalf("unexpected outcome: %+v", outcome)
	}
}

func TestFlowWorkspaceSelectionByKind(t *testing.T) {
	exchanges := []fakeExchange{
		{
			method: http.MethodGet, path: "/oauth/authorize", status: http.StatusFound,
			headers: map[string]string{"Location": "https://auth.openai.com/choose-an-account"},
		},
		{
			method: http.MethodGet, path: "/choose-an-account", status: http.StatusOK,
			response: `<html><script>["unified_sessions",["id","us_ws_session"]]</script></html>`,
		},
		{
			method: http.MethodPost, path: "/api/accounts/session/select", status: http.StatusOK,
			response: `{"continue_url":"https://auth.openai.com/sign-in-with-chatgpt/codex/consent","oai-client-auth-session":{"workspaces":[{"id":"ws_personal_123","kind":"personal"},{"id":"ws_team_456","kind":"team"}]}}`,
		},
		{
			method: http.MethodPost, path: "/api/accounts/workspace/select", status: http.StatusOK,
			response: `{"continue_url":"http://localhost:1455/auth/callback?code=team_code_789&state=state1"}`,
		},
	}

	rt := &fakeRoundTripper{exchanges: exchanges}
	client := NewClientWithTransport(rt, sentinel.DefaultEnvironment("https://auth.openai.com", "test-agent"))
	_, outcome, err := client.Start(context.Background(), testAuthURL, Credentials{
		Workspace: "team",
	})
	if err != nil {
		t.Fatalf("Start() error = %v", err)
	}
	if !outcome.Completed() || outcome.Code != "team_code_789" {
		t.Fatalf("unexpected outcome: %+v", outcome)
	}
	if got := rt.bodies["/api/accounts/workspace/select"]; !strings.Contains(got, `"workspace_id":"ws_team_456"`) {
		t.Errorf("workspace select body = %q, want ws_team_456", got)
	}
}

func TestFlowDirectCodexConsentLanding(t *testing.T) {
	exchanges := []fakeExchange{
		{
			method: http.MethodGet, path: "/oauth/authorize", status: http.StatusFound,
			headers: map[string]string{"Location": "https://auth.openai.com/log-in"},
		},
		{
			method: http.MethodGet, path: "/log-in", status: http.StatusOK,
			response: `<html>log-in</html>`,
		},
		{
			method: http.MethodPost, path: "/backend-api/sentinel/req", status: http.StatusOK,
			response: `{"token":"sent-cont","proofofwork":{"required":false}}`,
		},
		{
			method: http.MethodPost, path: "/api/accounts/authorize/continue", status: http.StatusOK,
			response: `{"continue_url":"https://auth.openai.com/log-in/password"}`,
		},
		{
			method: http.MethodGet, path: "/log-in/password", status: http.StatusOK,
			response: `<html>pass</html>`,
		},
		{
			method: http.MethodPost, path: "/backend-api/sentinel/req", status: http.StatusOK,
			response: `{"token":"sent-pw","proofofwork":{"required":false}}`,
		},
		{
			method: http.MethodPost, path: "/api/accounts/password/verify", status: http.StatusOK,
			response: `{"continue_url":"https://auth.openai.com/sign-in-with-chatgpt/codex/consent"}`,
		},
		{
			method: http.MethodGet, path: "/sign-in-with-chatgpt/codex/consent", status: http.StatusOK,
			response: `<html><script>["unified_sessions",["id","us_consent_direct"]]</script></html>`,
		},
		{
			method: http.MethodPost, path: "/api/accounts/session/select", status: http.StatusOK,
			response: `{"continue_url":"https://auth.openai.com/sign-in-with-chatgpt/codex/consent","oai-client-auth-session":{"workspaces":[{"id":"ws_team_999","kind":"team"}]}}`,
		},
		{
			method: http.MethodPost, path: "/api/accounts/workspace/select", status: http.StatusOK,
			response: `{"continue_url":"http://localhost:1455/auth/callback?code=consent_direct_code&state=state1"}`,
		},
	}

	client := testAuthClient(exchanges)
	_, outcome, err := client.Start(context.Background(), testAuthURL+"&prompt=login", Credentials{
		Email:     "test@example.test",
		Password:  "secret-password",
		Workspace: "team",
	})
	if err != nil {
		t.Fatalf("Start() error = %v", err)
	}
	if !outcome.Completed() || outcome.Code != "consent_direct_code" {
		t.Fatalf("unexpected outcome: %+v", outcome)
	}
}
