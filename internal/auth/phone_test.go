package auth

import (
	"context"
	"net/http"
	"testing"
)

func TestLoginRecognizesRequiredPhoneVerification(t *testing.T) {
	client := testAuthClient([]fakeExchange{
		{method: http.MethodGet, path: "/oauth/authorize", status: http.StatusFound, headers: map[string]string{"Location": "https://auth.openai.com/add-phone"}},
		{method: http.MethodGet, path: "/add-phone", status: http.StatusOK},
		{method: http.MethodGet, path: "/api/accounts/client_auth_session_dump", status: http.StatusOK, response: `{"client_auth_session":{"session_id":"test-session"}}`},
	})
	_, outcome, err := client.Start(context.Background(), testAuthURL, Credentials{})
	if err != nil || outcome.Challenge == nil || outcome.Challenge.Kind != "phone" {
		t.Fatalf("required phone verification did not produce a prompt: %v", err)
	}
}
