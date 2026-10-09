package auth

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestStartRejectsUntrustedOAuthRequests(t *testing.T) {
	for _, raw := range []string{
		strings.Replace(testAuthURL, "https://auth.openai.com", "https://example.test", 1),
		strings.Replace(testAuthURL, "https://", "http://", 1),
		strings.Replace(testAuthURL, "state=state1", "state=", 1),
		strings.Replace(testAuthURL, "response_type=code", "response_type=token", 1),
		testAuthURL + "&state=other",
		strings.Replace(testAuthURL, "http://localhost:1455/auth/callback", "http://example.test/callback", 1),
	} {
		t.Run(raw, func(t *testing.T) {
			_, outcome, err := testAuthClient(nil).Start(context.Background(), raw, Credentials{})
			if err == nil || outcome.Completed() {
				t.Fatal("untrusted OAuth request was accepted")
			}
		})
	}
}

func TestFlowRejectsInvalidCallbacks(t *testing.T) {
	for _, callback := range []string{
		"http://localhost:1455/auth/callback?code=secret&state=wrong",
		"http://localhost:1455/other?code=secret&state=state1",
		"http://localhost:9999/auth/callback?code=secret&state=state1",
		"https://example.test/auth/callback?code=secret&state=state1",
		"http://localhost:1455/auth/callback?error=access_denied&state=state1",
		"http://localhost:1455/auth/callback?state=state1",
		"http://localhost:1455/auth/callback?code=secret&state=state1&state=wrong",
	} {
		t.Run(callback, func(t *testing.T) {
			client := testAuthClient([]fakeExchange{{
				method: http.MethodGet, path: "/oauth/authorize", status: http.StatusFound,
				headers: map[string]string{"Location": callback},
			}})
			_, outcome, err := client.Start(context.Background(), testAuthURL, Credentials{})
			if err == nil || outcome.Completed() {
				t.Fatal("invalid OAuth callback was accepted")
			}
			if strings.Contains(err.Error(), "secret") {
				t.Fatal("callback code leaked into the error")
			}
		})
	}
}

func TestNavigationRejectsUntrustedInitialDestination(t *testing.T) {
	protocol, err := testAuthClient(nil).newFlow()
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = protocol.navigate(context.Background(), "https://example.test/", "", protocol.chatgptNavigationAllowed)
	if err == nil {
		t.Fatal("navigation accepted an untrusted initial destination")
	}
}

func TestOpenAIOriginRequiresHTTPS(t *testing.T) {
	for _, raw := range []string{"http://auth.openai.com/", "https://auth.openai.com:444/", "https://user@chatgpt.com/"} {
		u, _ := url.Parse(raw)
		if isOpenAIOrigin(u) {
			t.Errorf("accepted unsafe origin %q", raw)
		}
	}
}
