package auth

import (
	"context"
	"net/http"
	"net/url"
	"testing"
)

func TestConsentRejectsUnmatchedAccount(t *testing.T) {
	client := testAuthClient([]fakeExchange{{
		method: http.MethodPost, path: "/api/accounts/session/select", status: http.StatusOK,
		response: `{"oai-client-auth-session":{"unified_sessions":[{"id":"other-session","username":{"value":"other@example.test"}}]}}`,
	}})
	protocol, err := client.newFlow()
	if err != nil {
		t.Fatal(err)
	}
	choose, _ := url.Parse("https://auth.openai.com/choose-an-account")
	_, err = protocol.completeCodexConsent(context.Background(), choose, nil, "requested@example.test", "")
	if err == nil {
		t.Fatal("consent selected a session belonging to a different account")
	}
}

func TestSessionSelectionMatchesEmailWithoutCase(t *testing.T) {
	protocol := &loginFlow{}
	sessions := []unifiedSessionEntry{
		{ID: "other", Username: username{Value: "other@example.test"}},
		{ID: "requested", Username: username{Value: "User@Example.Test"}},
	}
	if got := protocol.matchSessionID(sessions, "user@example.test"); got != "requested" {
		t.Fatalf("selected %q instead of the requested account", got)
	}
}
