package auth

import (
	"context"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestCaptureSessionUsesRefreshedCookies(t *testing.T) {
	flow := newRefreshingSessionFlow(t)
	got, err := flow.captureSession(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got.CookieHeader, "__Secure-next-auth.session-token=refreshed") || got.SessionToken != "refreshed" {
		t.Errorf("captureSession returned stale cookies: %+v", got)
	}
}

func newRefreshingSessionFlow(t *testing.T) *loginFlow {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/auth/session" {
			t.Errorf("unexpected request path %q", r.URL.Path)
		}
		http.SetCookie(w, &http.Cookie{Name: "__Secure-next-auth.session-token", Value: "refreshed", Path: "/"})
		_, _ = w.Write([]byte(`{"accessToken":"access"}`))
	}))
	t.Cleanup(server.Close)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	origin, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	jar.SetCookies(origin, []*http.Cookie{{Name: "__Secure-next-auth.session-token", Value: "original", Path: "/"}})
	return &loginFlow{
		jar:       jar,
		http:      &http.Client{Jar: jar},
		endpoints: endpointSet{Chat: server.URL, Auth: server.URL},
	}
}
