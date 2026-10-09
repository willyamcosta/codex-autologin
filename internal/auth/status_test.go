package auth

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

type statusFakeRoundTripper struct {
	authenticated bool
	sessionError  bool
	serverError   bool
	rotateCookies bool
}

func (s *statusFakeRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	header := make(http.Header)
	header.Set("content-type", "application/json")
	if s.serverError {
		return &http.Response{StatusCode: http.StatusServiceUnavailable, Header: header, Body: io.NopCloser(strings.NewReader(`{}`))}, nil
	}
	if !s.authenticated {
		return &http.Response{
			StatusCode: http.StatusUnauthorized,
			Header:     header,
			Body:       io.NopCloser(strings.NewReader(`{}`)),
		}, nil
	}
	if strings.Contains(req.URL.Path, "api/auth/session") {
		if s.rotateCookies {
			header.Add("Set-Cookie", "__Secure-next-auth.session-token.0=new; Path=/; HttpOnly")
			header.Add("Set-Cookie", "__Secure-next-auth.session-token.1=; Max-Age=0; Path=/; HttpOnly")
		}
		body := `{"user":{"email":"test@example.test","name":"Tester"},"accessToken":"token123"}`
		if s.sessionError {
			body = `{"user":{"email":"test@example.test"},"accessToken":"token123","error":"RefreshAccessTokenError"}`
		}
		return &http.Response{StatusCode: http.StatusOK, Header: header, Body: io.NopCloser(strings.NewReader(body))}, nil
	}
	if strings.Contains(req.URL.Path, "backend-api/me") {
		return &http.Response{StatusCode: http.StatusOK, Header: header, Body: io.NopCloser(strings.NewReader(`{"plan_type":"plus"}`))}, nil
	}
	if strings.Contains(req.URL.Path, "backend-api/wham/usage") {
		body := `{"plan_type":"plus","rate_limit":{"allowed":true,"limit_reached":false,"primary_window":{"used_percent":15,"limit_window_seconds":18000,"reset_after_seconds":12000},"secondary_window":{"used_percent":40,"limit_window_seconds":604800,"reset_after_seconds":300000}},"credits":{"has_credits":false,"balance":"0"}}`
		return &http.Response{StatusCode: http.StatusOK, Header: header, Body: io.NopCloser(strings.NewReader(body))}, nil
	}
	return &http.Response{StatusCode: http.StatusOK, Header: header, Body: io.NopCloser(strings.NewReader(`{}`))}, nil
}

func TestCheckSessionHealthReturnsRotatedCookies(t *testing.T) {
	client := &Client{transport: &statusFakeRoundTripper{authenticated: true, rotateCookies: true}}
	health, err := client.CheckSessionHealth(context.Background(), "__Secure-next-auth.session-token.0=old; __Secure-next-auth.session-token.1=stale; context=abc")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(health.CookieHeader, "__Secure-next-auth.session-token.0=new") || strings.Contains(health.CookieHeader, "stale") || !strings.Contains(health.CookieHeader, "context=abc") {
		t.Fatal("session cookie rotation was not preserved")
	}
}

func TestCheckSessionHealthReportsServerFailure(t *testing.T) {
	client := &Client{transport: &statusFakeRoundTripper{serverError: true}}
	_, err := client.CheckSessionHealth(context.Background(), "session=present")
	if err == nil {
		t.Fatal("expected server failure to be reported")
	}
}

func TestCheckSessionHealthRefreshError(t *testing.T) {
	client := &Client{transport: &statusFakeRoundTripper{authenticated: true, sessionError: true}}
	health, err := client.CheckSessionHealth(context.Background(), "session=expired")
	if err != nil || health.Active {
		t.Fatalf("health.Active = %v, error = %v; want inactive", health.Active, err)
	}
}

func TestCheckSessionHealthActive(t *testing.T) {
	client := &Client{transport: &statusFakeRoundTripper{authenticated: true}}
	health, err := client.CheckSessionHealth(context.Background(), "session=abc")
	if err != nil {
		t.Fatalf("CheckSessionHealth error: %v", err)
	}
	if !health.Active || health.Email != "test@example.test" || health.PlanType != "plus" {
		t.Errorf("health = %+v, want active plus session", health)
	}
	if health.Usage == nil || health.Usage.RateLimit.PrimaryWindow.UsedPercent != 15 {
		t.Fatalf("health.Usage not parsed properly: %+v", health.Usage)
	}
}

func TestCheckSessionHealthInactive(t *testing.T) {
	client := &Client{transport: &statusFakeRoundTripper{authenticated: false}}
	health, err := client.CheckSessionHealth(context.Background(), "session=expired")
	if err != nil {
		t.Fatalf("CheckSessionHealth error: %v", err)
	}
	if health.Active {
		t.Errorf("health.Active = true, want false")
	}
}
