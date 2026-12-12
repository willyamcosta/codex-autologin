package auth

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"testing"
)

func TestEmailLoginSendsPendingCodeBeforePrompting(t *testing.T) {
	for _, tc := range []struct {
		name    string
		pending bool
		status  int
	}{
		{name: "initial send required", pending: true, status: http.StatusOK},
		{name: "already sent", status: http.StatusOK},
		{name: "delivery failure", pending: true, status: http.StatusServiceUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := testAuthClient(pendingEmailDeliveryExchanges(tc.pending, tc.status))
			_, outcome, err := client.Start(context.Background(), "", Credentials{Email: "user@example.test", AddPassword: true})
			if tc.status != http.StatusOK {
				if err == nil || outcome.Challenge != nil {
					t.Fatal("prompted for an email code after delivery failed")
				}
				return
			}
			if err != nil || outcome.Challenge == nil || outcome.Challenge.Kind != ChallengeEmailOTP {
				t.Fatalf("email challenge not reached: %v", err)
			}
			if len(client.transport.(*fakeRoundTripper).exchanges) != 0 {
				t.Fatal("prompted for a code without sending the pending email")
			}
		})
	}
}

func TestEmailLoginReadsPendingDeliveryFromServerSession(t *testing.T) {
	exchanges := pendingEmailDeliveryExchanges(true, http.StatusOK)
	exchanges[3].headers = nil
	state := fakeExchange{
		method: http.MethodGet, path: "/api/accounts/client_auth_session_dump", status: http.StatusOK,
		response: `{"client_auth_session":{"session_id":"test-session","email":"user@example.test","passwordless_email_otp_send_pending":true}}`,
	}
	exchanges = append(exchanges[:4], append([]fakeExchange{state}, exchanges[4:]...)...)
	client := testAuthClient(exchanges)
	_, outcome, err := client.Start(context.Background(), "", Credentials{Email: "user@example.test"})
	if err != nil || outcome.Challenge == nil || outcome.Challenge.Kind != ChallengeEmailOTP {
		t.Fatalf("email login: %v", err)
	}
	if len(client.transport.(*fakeRoundTripper).exchanges) != 0 {
		t.Fatal("prompted for a code without reading the server session and sending its pending email")
	}
}

func TestEmailLoginDoesNotPromptWithoutServerSession(t *testing.T) {
	for _, status := range []int{http.StatusOK, http.StatusServiceUnavailable} {
		client := testAuthClient(append(pendingEmailDeliveryExchanges(false, http.StatusOK)[:4], fakeExchange{
			method: http.MethodGet, path: "/api/accounts/client_auth_session_dump", status: status, response: `{}`,
		}))
		client.transport.(*fakeRoundTripper).exchanges[3].headers = nil
		_, outcome, err := client.Start(context.Background(), "", Credentials{Email: "user@example.test"})
		if err == nil || outcome.Challenge != nil {
			t.Fatal("prompted for a code without knowing whether its email was sent")
		}
	}
}

func pendingEmailDeliveryExchanges(pending bool, status int) []fakeExchange {
	payload := fmt.Sprintf(`{"session_id":"test-session","email":"user@example.test","passwordless_email_otp_send_pending":%t,"email_verification_mode":"passwordless_login"}`, pending)
	cookie := base64.RawURLEncoding.EncodeToString([]byte(payload))
	exchanges := []fakeExchange{
		{method: http.MethodGet, path: "/auth/login", status: http.StatusOK},
		{method: http.MethodGet, path: "/api/auth/csrf", status: http.StatusOK, response: `{"csrfToken":"csrf"}`},
		{method: http.MethodPost, path: "/api/auth/signin/openai", status: http.StatusOK, response: `{"url":"https://auth.openai.com/email-verification"}`},
		{method: http.MethodGet, path: "/email-verification", status: http.StatusOK, headers: map[string]string{"Set-Cookie": "oai-client-auth-session=" + cookie + "; Path=/; Secure; HttpOnly"}},
	}
	if pending {
		exchanges = append(exchanges,
			fakeExchange{method: http.MethodPost, path: "/backend-api/sentinel/req", status: http.StatusOK, response: `{"token":"sentinel","proofofwork":{"required":false}}`},
			fakeExchange{method: http.MethodPost, path: "/api/accounts/passwordless/send-otp", status: status, response: `{}`},
		)
	}
	return exchanges
}
