package auth

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"testing"
)

type passwordSetupTransport struct {
	*fakeRoundTripper
	setupRequests []bool
}

func (tr *passwordSetupTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Path == "/api/auth/signin/openai" {
		tr.setupRequests = append(tr.setupRequests, req.URL.Query().Get("post_login_add_password") == "true")
	}
	return tr.fakeRoundTripper.RoundTrip(req)
}

func TestPasswordAdditionUsesAuthorizedSetupFlow(t *testing.T) {
	for _, cookieIncludesSetup := range []bool{true, false} {
		t.Run(fmt.Sprintf("cookie_includes_setup_%t", cookieIncludesSetup), func(t *testing.T) {
			checkPasswordAdditionFlow(t, cookieIncludesSetup)
		})
	}
}

func checkPasswordAdditionFlow(t *testing.T, cookieIncludesSetup bool) {
	t.Helper()
	client := testAuthClient(passwordAdditionExchanges(cookieIncludesSetup))
	transport := &passwordSetupTransport{fakeRoundTripper: client.transport.(*fakeRoundTripper)}
	client.transport = transport
	flow, outcome, err := client.Start(context.Background(), "", Credentials{
		Email: "user@example.test", Password: "new-test-password", AddPassword: true,
	})
	if err != nil || outcome.Challenge == nil || outcome.Challenge.Kind != ChallengeEmailOTP {
		t.Fatalf("start password setup: %v", err)
	}
	if len(transport.setupRequests) != 1 || !transport.setupRequests[0] {
		t.Fatal("login did not request OpenAI's password addition flow")
	}
	outcome, err = flow.Resume(context.Background(), ChallengeResponse{Code: "123456"})
	if err != nil || !outcome.Completed() || !flow.UsedPassword() {
		t.Fatalf("new password was not verified by a fresh login: %v", err)
	}
	if len(transport.setupRequests) != 2 || transport.setupRequests[1] {
		t.Fatal("fresh login requested password setup again")
	}
	if len(transport.exchanges) != 0 {
		t.Fatalf("password setup left %d requests unfinished", len(transport.exchanges))
	}
}

func passwordAdditionExchanges(cookieIncludesSetup bool) []fakeExchange {
	exchanges := pendingEmailDeliveryExchanges(false, http.StatusOK)
	payload := fmt.Sprintf(`{"session_id":"test-session","post_login_add_password":%t}`, cookieIncludesSetup)
	cookie := base64.RawURLEncoding.EncodeToString([]byte(payload))
	exchanges = append(exchanges,
		fakeExchange{method: http.MethodPost, path: "/backend-api/sentinel/req", status: http.StatusOK, response: `{"token":"email-token","proofofwork":{"required":false}}`},
		fakeExchange{method: http.MethodPost, path: "/api/accounts/email-otp/validate", status: http.StatusOK, response: `{"continue_url":"https://auth.openai.com/reset-password/new-password"}`, headers: map[string]string{"Set-Cookie": "oai-client-auth-session=" + cookie + "; Path=/; Secure; HttpOnly"}},
		fakeExchange{method: http.MethodGet, path: "/reset-password/new-password", status: http.StatusOK},
	)
	if !cookieIncludesSetup {
		exchanges = append(exchanges, fakeExchange{method: http.MethodGet, path: "/api/accounts/client_auth_session_dump", status: http.StatusOK, response: `{"client_auth_session":{"post_login_add_password":true}}`})
	}
	continuation := "https://auth.openai.com/reset-password/success"
	if !cookieIncludesSetup {
		continuation = "https://auth.openai.com/workspace"
	}
	exchanges = append(exchanges,
		fakeExchange{method: http.MethodPost, path: "/backend-api/sentinel/req", status: http.StatusOK, response: `{"token":"setup-token","proofofwork":{"required":false}}`},
		fakeExchange{method: http.MethodPost, path: "/api/accounts/password/add", status: http.StatusOK, response: fmt.Sprintf(`{"continue_url":%q}`, continuation)},
	)
	freshLogin := passwordResetLoginExchanges()[:4]
	freshLogin[2].response = `{"url":"https://auth.openai.com/email-verification"}`
	exchanges = append(exchanges, freshLogin...)
	return append(exchanges,
		fakeExchange{method: http.MethodGet, path: "/email-verification", status: http.StatusOK},
		fakeExchange{method: http.MethodPost, path: "/backend-api/sentinel/req", status: http.StatusOK, response: `{"token":"login-token","proofofwork":{"required":false}}`},
		fakeExchange{method: http.MethodPost, path: "/api/accounts/password/verify", status: http.StatusOK, response: `{"continue_url":"https://chatgpt.com/api/auth/callback/openai?code=test-code"}`},
		fakeExchange{method: http.MethodGet, path: "/api/auth/callback/openai", status: http.StatusFound, headers: map[string]string{"Location": "https://chatgpt.com/"}},
		fakeExchange{method: http.MethodGet, path: "https://chatgpt.com/", status: http.StatusOK},
		fakeExchange{method: http.MethodGet, path: "/api/auth/session", status: http.StatusOK, response: `{"accessToken":"test-token"}`},
	)
}
