package auth

import (
	"context"
	"net/http"
	"testing"
)

func TestSavedPasswordLoginDoesNotAskForUnneededEmailCode(t *testing.T) {
	exchanges := pendingEmailDeliveryExchanges(false, http.StatusOK)
	exchanges = append(exchanges,
		fakeExchange{method: http.MethodGet, path: "/log-in/password", status: http.StatusOK},
		fakeExchange{method: http.MethodPost, path: "/backend-api/sentinel/req", status: http.StatusOK, response: `{"token":"sentinel","proofofwork":{"required":false}}`},
		fakeExchange{method: http.MethodPost, path: "/api/accounts/password/verify", status: http.StatusOK, response: `{"continue_url":"https://chatgpt.com/api/auth/callback/openai?code=chat-code&state=chat-state"}`},
		fakeExchange{method: http.MethodGet, path: "/api/auth/callback/openai", status: http.StatusFound, headers: map[string]string{"Location": "https://chatgpt.com/"}},
		fakeExchange{method: http.MethodGet, path: "https://chatgpt.com/", status: http.StatusOK},
		fakeExchange{method: http.MethodGet, path: "/api/auth/session", status: http.StatusOK, response: `{"accessToken":"session-token"}`},
	)
	client := testAuthClient(exchanges)
	flow, outcome, err := client.Start(context.Background(), "", Credentials{Email: "user@example.test", Password: "accepted-password"})
	if err != nil || !outcome.Completed() || !flow.UsedPassword() {
		t.Fatalf("saved password login did not complete without an email-code prompt: %v", err)
	}
	if len(client.transport.(*fakeRoundTripper).exchanges) != 0 {
		t.Fatal("saved password login skipped required requests")
	}
}
