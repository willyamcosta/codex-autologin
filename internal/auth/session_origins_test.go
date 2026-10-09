package auth

import (
	"context"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"
)

func TestCaptureKeepsCookieOrigins(t *testing.T) {
	client := testAuthClient(nil)
	client.jar, _ = cookiejar.New(nil)
	authURL, _ := url.Parse(client.endpoints.Auth)
	chatURL, _ := url.Parse(client.endpoints.Chat)
	client.jar.SetCookies(authURL, []*http.Cookie{{Name: "auth_only", Value: "auth-secret"}})
	client.jar.SetCookies(chatURL, []*http.Cookie{{Name: "chat_only", Value: "chat-secret"}})
	flow, err := client.newFlow()
	if err != nil {
		t.Fatal(err)
	}
	captured, err := flow.captureSession(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(captured.CookieHeader, "auth_only=") {
		t.Fatal("auth.openai.com cookie was included in ChatGPT cookies")
	}
	if captured.CookieHeader != "chat_only=chat-secret" || captured.AuthCookieHeader != "auth_only=auth-secret" {
		t.Fatal("captured cookies lost their origin")
	}
}
