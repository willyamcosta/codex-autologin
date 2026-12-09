package auth

import (
	"context"
	"net/http"
	"strings"
	"testing"
)

func TestAddPasswordUsesPasswordResetSentinel(t *testing.T) {
	transport := &fakeRoundTripper{exchanges: []fakeExchange{
		{
			method: http.MethodPost, path: "/backend-api/sentinel/req", status: http.StatusOK,
			response: `{"token":"sent-tok","proofofwork":{"required":false}}`,
		},
		{
			method: http.MethodPost, path: "/api/accounts/password/add", status: http.StatusOK,
			response: `{"continue_url":"https://auth.openai.com/reset-password/success"}`,
		},
	}}
	client := testAuthClient(nil)
	client.transport = transport

	if err := client.AddPassword(context.Background(), "new-password"); err != nil {
		t.Fatal(err)
	}
	body := transport.bodies["/api/accounts/password/add"]
	if !strings.Contains(body, `"password":"new-password"`) || len(transport.exchanges) != 0 {
		t.Fatalf("password body or requests do not match: body %q, pending %d", body, len(transport.exchanges))
	}
}

func TestRequiredPasswordResetNeedsExplicitConsent(t *testing.T) {
	exchanges := passwordResetLoginExchanges()
	client := testAuthClient(exchanges)

	_, outcome, err := client.Start(context.Background(), "", Credentials{
		Email:    "user@example.test",
		Password: "new-password",
	})
	if err != nil {
		t.Fatal(err)
	}
	if outcome.Challenge == nil || outcome.Challenge.Kind != ChallengePasswordReset {
		t.Fatalf("challenge = %#v, want password reset", outcome.Challenge)
	}
}

func TestRequiredPasswordResetCompletesWhenAllowed(t *testing.T) {
	exchanges := append(passwordResetLoginExchanges(),
		fakeExchange{
			method: http.MethodPost, path: "/backend-api/sentinel/req", status: http.StatusOK,
			response: `{"token":"reset-sentinel","proofofwork":{"required":false}}`,
		},
		fakeExchange{
			method: http.MethodPost, path: "/api/accounts/password/reset", status: http.StatusOK,
			response: `{"continue_url":"https://auth.openai.com/reset-password/success"}`,
		},
		fakeExchange{method: http.MethodGet, path: "/auth/login", status: http.StatusOK, response: `<html>login</html>`},
		fakeExchange{method: http.MethodGet, path: "/api/auth/csrf", status: http.StatusOK, response: `{"csrfToken":"csrf"}`},
		fakeExchange{method: http.MethodPost, path: "/api/auth/signin/openai", status: http.StatusOK, response: `{"url":"https://auth.openai.com/log-in/password"}`},
		fakeExchange{method: http.MethodGet, path: "/log-in/password", status: http.StatusOK, response: `<html>password</html>`},
		fakeExchange{method: http.MethodPost, path: "/backend-api/sentinel/req", status: http.StatusOK, response: `{"token":"new-login-sentinel","proofofwork":{"required":false}}`},
		fakeExchange{method: http.MethodPost, path: "/api/accounts/password/verify", status: http.StatusOK, response: `{"continue_url":"https://chatgpt.com/api/auth/callback/openai?code=chat_code&state=st1"}`},
		fakeExchange{
			method: http.MethodGet, path: "/api/auth/callback/openai", status: http.StatusFound,
			headers: map[string]string{"Location": "https://chatgpt.com/"},
		},
		fakeExchange{method: http.MethodGet, path: "https://chatgpt.com/", status: http.StatusOK},
		fakeExchange{method: http.MethodGet, path: "/api/auth/session", status: http.StatusOK, response: `{"accessToken":"token"}`},
	)
	client := testAuthClient(exchanges)

	_, outcome, err := client.Start(context.Background(), "", Credentials{
		Email:       "user@example.test",
		Password:    "new-password",
		AddPassword: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !outcome.Completed() {
		t.Fatalf("outcome = %#v, want completed login", outcome)
	}
	transport := client.transport.(*fakeRoundTripper)
	if len(transport.exchanges) != 0 {
		t.Fatalf("password reset left %d expected requests unused", len(transport.exchanges))
	}
}

func passwordResetLoginExchanges() []fakeExchange {
	return []fakeExchange{
		{method: http.MethodGet, path: "/auth/login", status: http.StatusOK, response: `<html>login</html>`},
		{method: http.MethodGet, path: "/api/auth/csrf", status: http.StatusOK, response: `{"csrfToken":"csrf"}`},
		{method: http.MethodPost, path: "/api/auth/signin/openai", status: http.StatusOK, response: `{"url":"https://auth.openai.com/log-in/password"}`},
		{method: http.MethodGet, path: "/log-in/password", status: http.StatusOK, response: `<html>password</html>`},
		{method: http.MethodPost, path: "/backend-api/sentinel/req", status: http.StatusOK, response: `{"token":"login-sentinel","proofofwork":{"required":false}}`},
		{method: http.MethodPost, path: "/api/accounts/password/verify", status: http.StatusOK, response: `{"continue_url":"https://auth.openai.com/reset-password/new-password"}`},
		{method: http.MethodGet, path: "/reset-password/new-password", status: http.StatusOK, response: `<html>new password</html>`},
	}
}
