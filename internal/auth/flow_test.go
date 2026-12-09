package auth

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"codex-autologin/internal/sentinel"
)

type fakeExchange struct {
	method   string
	path     string
	status   int
	headers  map[string]string
	response string
}

type fakeRoundTripper struct {
	exchanges []fakeExchange
	bodies    map[string]string
}

func (f *fakeRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Body != nil {
		raw, _ := io.ReadAll(req.Body)
		if f.bodies == nil {
			f.bodies = make(map[string]string)
		}
		f.bodies[req.URL.Path] = string(raw)
	}
	for i, ex := range f.exchanges {
		if req.Method == ex.method && strings.Contains(req.URL.String(), ex.path) {
			f.exchanges = append(f.exchanges[:i], f.exchanges[i+1:]...)
			header := make(http.Header)
			for k, v := range ex.headers {
				header.Set(k, v)
			}
			return &http.Response{
				StatusCode: ex.status,
				Header:     header,
				Body:       io.NopCloser(strings.NewReader(ex.response)),
				Request:    req,
			}, nil
		}
	}
	header := make(http.Header)
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     header,
		Body:       io.NopCloser(strings.NewReader(`{}`)),
		Request:    req,
	}, nil
}

func testAuthClient(exchanges []fakeExchange) *Client {
	env := sentinel.DefaultEnvironment("https://auth.openai.com", "test-agent")
	return NewClientWithTransport(&fakeRoundTripper{exchanges: exchanges}, env)
}

const testAuthURL = "https://auth.openai.com/oauth/authorize?response_type=code&client_id=app_test&redirect_uri=http://localhost:1455/auth/callback&state=state1"

func TestFlowAwaitsCredentials(t *testing.T) {
	exchanges := []fakeExchange{
		{
			method: http.MethodGet, path: "/oauth/authorize", status: http.StatusFound,
			headers: map[string]string{"Location": "https://auth.openai.com/log-in"},
		},
	}
	client := testAuthClient(exchanges)
	ctx := context.Background()

	_, outcome, err := client.Start(ctx, testAuthURL, Credentials{})
	if err != nil {
		t.Fatalf("Start() error = %v", err)
	}
	if outcome.Completed() || outcome.Challenge == nil || outcome.Challenge.Kind != ChallengeEmail {
		t.Fatalf("expected ChallengeEmail, got %#v", outcome)
	}
}

func TestFlowSuccessfulPasswordLogin(t *testing.T) {
	exchanges := []fakeExchange{
		{
			method: http.MethodGet, path: "/oauth/authorize", status: http.StatusFound,
			headers: map[string]string{
				"Location": "https://auth.openai.com/log-in",
			},
		},
		{
			method: http.MethodGet, path: "/auth/login", status: http.StatusOK,
			response: `<html>login</html>`,
		},
		{
			method: http.MethodGet, path: "/api/auth/csrf", status: http.StatusOK,
			response: `{"csrfToken":"csrf_token_abc"}`,
		},
		{
			method: http.MethodPost, path: "/api/auth/signin/openai", status: http.StatusOK,
			response: `{"url":"https://auth.openai.com/log-in/password"}`,
		},
		{
			method: http.MethodGet, path: "/log-in/password", status: http.StatusOK,
			response: `<html>pass</html>`,
		},
		{
			method: http.MethodPost, path: "/backend-api/sentinel/req", status: http.StatusOK,
			response: `{"token":"sent-tok","proofofwork":{"required":false}}`,
		},
		{
			method: http.MethodPost, path: "/api/accounts/password/verify", status: http.StatusOK,
			response: `{"continue_url":"https://chatgpt.com/api/auth/callback/openai?code=chat_code&state=st1"}`,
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
			headers: map[string]string{"Location": "https://auth.openai.com/choose-an-account"},
		},
		{
			method: http.MethodGet, path: "/choose-an-account", status: http.StatusOK,
			response: `<html><script>["unified_sessions",["id","us_test_session"]]</script></html>`,
		},
		{
			method: http.MethodPost, path: "/api/accounts/session/select", status: http.StatusOK,
			response: `{"continue_url":"https://auth.openai.com/sign-in-with-chatgpt/codex/consent","oai-client-auth-session":{"workspaces":[{"id":"ws_personal_123","kind":"personal"}]}}`,
		},
		{
			method: http.MethodPost, path: "/api/accounts/workspace/select", status: http.StatusOK,
			response: `{"continue_url":"http://localhost:1455/auth/callback?code=auth_code_123&state=state1"}`,
		},
	}

	client := testAuthClient(exchanges)
	ctx := context.Background()

	flow, outcome, err := client.Start(ctx, testAuthURL, Credentials{
		Email:    "test@example.test",
		Password: "secret-password",
	})
	if err != nil {
		t.Fatalf("Start() error = %v", err)
	}
	if !outcome.Completed() {
		t.Fatalf("expected completed outcome, got challenge=%+v", outcome.Challenge)
	}
	if outcome.Code != "auth_code_123" {
		t.Errorf("Code = %q, want auth_code_123", outcome.Code)
	}
	if outcome.State != "state1" {
		t.Errorf("State = %q, want state1", outcome.State)
	}
	if !flow.UsedPassword() {
		t.Error("completed password login was not recorded")
	}
}

func TestFlowTOTPChallenge(t *testing.T) {
	exchanges := []fakeExchange{
		{
			method: http.MethodGet, path: "/oauth/authorize", status: http.StatusFound,
			headers: map[string]string{"Location": "https://auth.openai.com/log-in"},
		},
		{
			method: http.MethodGet, path: "/auth/login", status: http.StatusOK,
			response: `<html>login</html>`,
		},
		{
			method: http.MethodGet, path: "/api/auth/csrf", status: http.StatusOK,
			response: `{"csrfToken":"csrf_token_abc"}`,
		},
		{
			method: http.MethodPost, path: "/api/auth/signin/openai", status: http.StatusOK,
			response: `{"url":"https://auth.openai.com/log-in/password"}`,
		},
		{
			method: http.MethodGet, path: "/log-in/password", status: http.StatusOK,
			response: `<html>pass</html>`,
		},
		{
			method: http.MethodPost, path: "/backend-api/sentinel/req", status: http.StatusOK,
			response: `{"token":"sent-tok","proofofwork":{"required":false}}`,
		},
		{
			method: http.MethodPost, path: "/api/accounts/password/verify", status: http.StatusOK,
			response: `{"continue_url":"https://auth.openai.com/mfa-challenge/factor_abc","page":{"type":"mfa_challenge","payload":{"factor_id":"factor_abc"}}}`,
		},
		{
			method: http.MethodPost, path: "/api/accounts/mfa/verify", status: http.StatusOK,
			response: `{"continue_url":"https://chatgpt.com/api/auth/callback/openai?code=chat_code&state=st1"}`,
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
			headers: map[string]string{"Location": "https://auth.openai.com/choose-an-account"},
		},
		{
			method: http.MethodGet, path: "/choose-an-account", status: http.StatusOK,
			response: `<html><script>["unified_sessions",["id","us_test_session"]]</script></html>`,
		},
		{
			method: http.MethodPost, path: "/api/accounts/session/select", status: http.StatusOK,
			response: `{"continue_url":"https://auth.openai.com/sign-in-with-chatgpt/codex/consent","oai-client-auth-session":{"workspaces":[{"id":"ws_personal_123","kind":"personal"}]}}`,
		},
		{
			method: http.MethodPost, path: "/api/accounts/workspace/select", status: http.StatusOK,
			response: `{"continue_url":"http://localhost:1455/auth/callback?code=totp_code_123&state=state1"}`,
		},
	}

	client := testAuthClient(exchanges)
	ctx := context.Background()

	_, outcome, err := client.Start(ctx, testAuthURL, Credentials{
		Email:      "test@example.test",
		Password:   "secret-password",
		TOTPSecret: "JBSWY3DPEHPK3PXP",
	})
	if err != nil {
		t.Fatalf("Start() error = %v", err)
	}
	if !outcome.Completed() {
		t.Fatalf("expected completed outcome, got challenge=%+v", outcome.Challenge)
	}
	if outcome.Code != "totp_code_123" {
		t.Errorf("Code = %q, want totp_code_123", outcome.Code)
	}
}

func TestFlowDirectChooseAnAccountWhenAlreadyAuthenticated(t *testing.T) {
	exchanges := []fakeExchange{
		{
			method: http.MethodGet, path: "/oauth/authorize", status: http.StatusFound,
			headers: map[string]string{"Location": "https://auth.openai.com/choose-an-account"},
		},
		{
			method: http.MethodGet, path: "/choose-an-account", status: http.StatusOK,
			response: `<html><script>["unified_sessions",["id","us_cached_session"]]</script></html>`,
		},
		{
			method: http.MethodPost, path: "/api/accounts/session/select", status: http.StatusOK,
			response: `{"continue_url":"https://auth.openai.com/sign-in-with-chatgpt/codex/consent","oai-client-auth-session":{"workspaces":[{"id":"ws_cached","kind":"personal"}]}}`,
		},
		{
			method: http.MethodPost, path: "/api/accounts/workspace/select", status: http.StatusOK,
			response: `{"continue_url":"http://localhost:1455/auth/callback?code=cached_code_456&state=state1"}`,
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
	if outcome.Code != "cached_code_456" {
		t.Errorf("Code = %q, want cached_code_456", outcome.Code)
	}
}
