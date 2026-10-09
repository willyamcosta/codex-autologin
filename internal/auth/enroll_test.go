package auth

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

type enrollFakeRoundTripper struct {
	lastUserAgent string
}

func (e *enrollFakeRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	e.lastUserAgent = req.Header.Get("user-agent")
	header := make(http.Header)
	header.Set("content-type", "application/json")
	if strings.HasSuffix(req.URL.Path, "/mfa/enroll") {
		body := `{"secret":"JBSWY3DPEHPK3PXP","session_id":"sess123","factor":{"id":"fac1"}}`
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     header,
			Body:       io.NopCloser(strings.NewReader(body)),
		}, nil
	}
	body := `{"success":true,"recovery_codes":["rec-123"]}`
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     header,
		Body:       io.NopCloser(strings.NewReader(body)),
	}, nil
}

func TestEnrollTOTPRoundTrip(t *testing.T) {
	tripper := &enrollFakeRoundTripper{}
	client := &Client{transport: tripper}
	secret, codes, err := client.EnrollTOTP(context.Background(), "test-token", "test-cookies")
	if err != nil {
		t.Fatalf("EnrollTOTP error: %v", err)
	}
	if secret != "JBSWY3DPEHPK3PXP" {
		t.Errorf("secret = %s, want JBSWY3DPEHPK3PXP", secret)
	}
	if len(codes) != 1 || codes[0] != "rec-123" {
		t.Errorf("codes = %v, want [rec-123]", codes)
	}
	if tripper.lastUserAgent == "" {
		t.Error("expected non-empty user-agent header")
	}
}
