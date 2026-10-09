package auth

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

type requestSafetyTransport func(*http.Request) (*http.Response, error)

func (transport requestSafetyTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return transport(req)
}

func TestAuthenticatedRequestsHaveDeadline(t *testing.T) {
	client := &Client{timeout: time.Second, transport: requestSafetyTransport(func(req *http.Request) (*http.Response, error) {
		deadline, ok := req.Context().Deadline()
		if !ok || time.Until(deadline) > time.Second {
			t.Error("authenticated request has no bounded deadline")
		}
		return &http.Response{StatusCode: http.StatusUnauthorized, Body: io.NopCloser(strings.NewReader(""))}, nil
	})}
	_, _ = client.CheckSessionHealth(context.Background(), "test-cookie=value")
}

func TestStatusJSONDoesNotExposeAccessToken(t *testing.T) {
	raw, err := json.Marshal(SessionHealth{Active: true, AccessToken: "private-token"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "private-token") {
		t.Fatal("status JSON exposed the access token")
	}
}

func TestHTTPFailureDoesNotExposeResponseSecrets(t *testing.T) {
	req, _ := http.NewRequest(http.MethodPost, "https://auth.openai.com/verify?code=private-code", nil)
	err := requireSuccess(&http.Response{StatusCode: http.StatusBadRequest, Request: req}, []byte(`{"token":"private-token"}`))
	if strings.Contains(err.Error(), "private-") {
		t.Fatal("HTTP diagnostic exposed request or response secrets")
	}
}

func TestNetworkFailureDoesNotExposeURLSecrets(t *testing.T) {
	client := testAuthClient(nil)
	client.transport = requestSafetyTransport(func(req *http.Request) (*http.Response, error) {
		return nil, &url.Error{Op: "Get", URL: req.URL.String(), Err: io.ErrUnexpectedEOF}
	})
	protocol, err := client.newFlow()
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodGet, "https://auth.openai.com/verify?code=private-code", nil)
	_, _, err = protocol.send(req)
	if err == nil || strings.Contains(err.Error(), "private-code") {
		t.Fatal("network diagnostic did not redact the request URL")
	}
}

type trackedResponseBody struct {
	io.Reader
	closed bool
}

func (body *trackedResponseBody) Close() error {
	body.closed = true
	return nil
}

func TestUsageErrorResponsesAreClosed(t *testing.T) {
	var bodies []*trackedResponseBody
	client := &Client{transport: requestSafetyTransport(func(req *http.Request) (*http.Response, error) {
		body := &trackedResponseBody{Reader: strings.NewReader(`{}`)}
		bodies = append(bodies, body)
		return &http.Response{StatusCode: http.StatusServiceUnavailable, Body: body}, nil
	})}
	health := SessionHealth{AccessToken: "test-token"}
	client.enrichPlanType(context.Background(), &health, "")
	client.enrichCodexUsage(context.Background(), &health, "")
	for _, body := range bodies {
		if !body.closed {
			t.Error("error response body was left open")
		}
	}
}

func TestUsageRequestsUseRotatedCookies(t *testing.T) {
	client := &Client{transport: requestSafetyTransport(func(req *http.Request) (*http.Response, error) {
		header := make(http.Header)
		body := `{}`
		if req.URL.Path == "/api/auth/session" {
			header.Add("Set-Cookie", "session=new; Path=/")
			body = `{"user":{"email":"user@example.test"},"accessToken":"test"}`
		} else if req.Header.Get("Cookie") != "session=new" {
			t.Error("usage request used the old session cookie")
		}
		return &http.Response{StatusCode: http.StatusOK, Header: header, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	if _, err := client.CheckSessionHealth(context.Background(), "session=old"); err != nil {
		t.Fatal(err)
	}
}
