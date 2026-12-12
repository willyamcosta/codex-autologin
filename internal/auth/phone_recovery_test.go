package auth

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
)

func phoneStartExchanges() []fakeExchange {
	return []fakeExchange{
		{method: http.MethodGet, path: "/oauth/authorize", status: http.StatusFound, headers: map[string]string{"Location": "https://auth.openai.com/add-phone"}},
		{method: http.MethodGet, path: "/add-phone", status: http.StatusOK},
		{method: http.MethodGet, path: "/api/accounts/client_auth_session_dump", status: http.StatusOK, response: `{"client_auth_session":{"session_id":"test-session","multi_channel_allowed":true}}`},
	}
}

func phoneSentinelExchange() fakeExchange {
	return fakeExchange{method: http.MethodPost, path: "/backend-api/sentinel/req", status: http.StatusOK, response: `{"token":"test-token","proofofwork":{"required":false}}`}
}

func TestPhoneVerificationRecoversWithoutRestartingLogin(t *testing.T) {
	exchanges := append(phoneStartExchanges(),
		fakeExchange{method: http.MethodPost, path: "/add-phone/send", status: 400, response: `{"error":{"code":"phone_number_in_use"}}`},
		fakeExchange{method: http.MethodPost, path: "/add-phone/send", status: 200, response: `{"continue_url":"https://auth.openai.com/phone-verification"}`},
		phoneSentinelExchange(),
		fakeExchange{method: http.MethodPost, path: "/phone-otp/validate", status: 401, response: `{"error":{"code":"wrong_phone_otp_code"}}`},
		phoneSentinelExchange(),
		fakeExchange{method: http.MethodPost, path: "/phone-otp/resend", status: 429, response: `{"error":{"code":"rate_limit_exceeded"}}`, headers: map[string]string{"Retry-After": "60"}},
		fakeExchange{method: http.MethodPost, path: "/add-phone/send", status: 200, response: `{}`},
		phoneSentinelExchange(),
		fakeExchange{method: http.MethodPost, path: "/phone-otp/send", status: 200, response: `{}`},
		phoneSentinelExchange(),
		fakeExchange{method: http.MethodPost, path: "/phone-otp/validate", status: 200, response: `{"continue_url":"http://localhost:1455/auth/callback?code=test-code&state=state1"}`},
	)
	client := testAuthClient(exchanges)
	flow, _, err := client.Start(context.Background(), testAuthURL, Credentials{})
	if err != nil {
		t.Fatal(err)
	}
	out := resumePhoneForTest(t, flow, ChallengeResponse{PhoneNumber: "+12025550123", PhoneChannel: PhoneSMS}, ChallengePhone)
	if !strings.Contains(out.Challenge.Phone.Message, "already in use") {
		t.Fatal("used number was not explained")
	}
	resumePhoneForTest(t, flow, ChallengeResponse{PhoneNumber: "+12025550124", PhoneChannel: PhoneWhatsApp}, ChallengePhoneOTP)
	out = resumePhoneForTest(t, flow, ChallengeResponse{Code: "654321"}, ChallengePhoneOTP)
	if !strings.Contains(out.Challenge.Phone.Message, "incorrect") {
		t.Fatal("wrong code was not explained")
	}
	out = resumePhoneForTest(t, flow, ChallengeResponse{Resend: true}, ChallengePhoneOTP)
	if !out.Challenge.Phone.RetryAt.After(time.Now()) {
		t.Fatal("server resend cooldown was lost")
	}
	before := len(client.transport.(*fakeRoundTripper).exchanges)
	resumePhoneForTest(t, flow, ChallengeResponse{Resend: true}, ChallengePhoneOTP)
	if before != len(client.transport.(*fakeRoundTripper).exchanges) {
		t.Fatal("resent during cooldown")
	}
	resumePhoneForTest(t, flow, ChallengeResponse{ChangePhone: true}, ChallengePhone)
	resumePhoneForTest(t, flow, ChallengeResponse{PhoneNumber: "+12025550125", PhoneChannel: PhoneSMS}, ChallengePhoneOTP)
	resumePhoneForTest(t, flow, ChallengeResponse{PhoneChannel: PhoneWhatsApp}, ChallengePhoneOTP)
	out, err = flow.Resume(context.Background(), ChallengeResponse{Code: "123456"})
	if err != nil || !out.Completed() || out.Code != "test-code" {
		t.Fatalf("phone login did not finish: %v", err)
	}
	if len(client.transport.(*fakeRoundTripper).exchanges) != 0 {
		t.Fatal("phone verification skipped required requests")
	}
	if !strings.Contains(client.transport.(*fakeRoundTripper).bodies["/api/accounts/add-phone/send"], "+12025550125") {
		t.Fatal("replacement number was not submitted")
	}
}

func resumePhoneForTest(t *testing.T, flow *Flow, response ChallengeResponse, kind ChallengeKind) Outcome {
	t.Helper()
	out, err := flow.Resume(context.Background(), response)
	if err != nil || out.Challenge == nil || out.Challenge.Kind != kind {
		t.Fatalf("phone action did not reach %s: %v", kind, err)
	}
	return out
}

func TestPhoneResendCooldownSurvivesRejectedCode(t *testing.T) {
	exchanges := append(phoneStartExchanges(),
		fakeExchange{method: http.MethodPost, path: "/add-phone/send", status: 200, response: `{}`},
		phoneSentinelExchange(),
		fakeExchange{method: http.MethodPost, path: "/phone-otp/resend", status: 429, response: `{}`, headers: map[string]string{"Retry-After": "60"}},
		phoneSentinelExchange(),
		fakeExchange{method: http.MethodPost, path: "/phone-otp/validate", status: 401, response: `{"error":{"code":"wrong_phone_otp_code"}}`},
	)
	client := testAuthClient(exchanges)
	flow, _, err := client.Start(context.Background(), testAuthURL, Credentials{})
	if err != nil {
		t.Fatal(err)
	}
	resumePhoneForTest(t, flow, ChallengeResponse{PhoneNumber: "+12025550123", PhoneChannel: PhoneSMS}, ChallengePhoneOTP)
	resumePhoneForTest(t, flow, ChallengeResponse{Resend: true}, ChallengePhoneOTP)
	out := resumePhoneForTest(t, flow, ChallengeResponse{Code: "654321"}, ChallengePhoneOTP)
	if !out.Challenge.Phone.RetryAt.After(time.Now()) {
		t.Fatal("a rejected code cleared the server's resend cooldown")
	}
}

func TestPhoneErrorsPreservePrivacyAndExplainRecovery(t *testing.T) {
	for _, tc := range []struct {
		code   string
		status int
		hint   string
	}{
		{"phone_number_in_use", 400, "already in use"},
		{"phone_max_usage_exceeded", 403, "maximum number of accounts"},
		{"voip_phone_disallowed", 400, "virtual phone"},
		{"rate_limit_exceeded", 429, "Wait"},
		{"verify_geo_block", 400, "region"},
		{"wrong_phone_otp_code", 401, "incorrect"},
		{"expired_code", 403, "expired"},
		{"unknown_provider_error", 500, "HTTP 500"},
	} {
		err := phoneResponseError(&http.Response{StatusCode: tc.status, Header: make(http.Header)}, []byte(`{"error":{"code":"`+tc.code+`","message":"private-phone-value"}}`))
		if !strings.Contains(err.Error(), tc.hint) || strings.Contains(err.Error(), "private-phone-value") {
			t.Fatalf("unsafe or unclear recovery message for %s", tc.code)
		}
	}
}

func TestPhoneResendAcceptsEmptySuccess(t *testing.T) {
	client := testAuthClient(append(phoneStartExchanges(),
		fakeExchange{method: http.MethodPost, path: "/add-phone/send", status: 200, response: `{}`},
		phoneSentinelExchange(),
		fakeExchange{method: http.MethodPost, path: "/phone-otp/resend", status: 204},
	))
	flow, _, err := client.Start(context.Background(), testAuthURL, Credentials{})
	if err != nil {
		t.Fatal(err)
	}
	resumePhoneForTest(t, flow, ChallengeResponse{PhoneNumber: "+12025550123", PhoneChannel: PhoneSMS}, ChallengePhoneOTP)
	out := resumePhoneForTest(t, flow, ChallengeResponse{Resend: true}, ChallengePhoneOTP)
	if !strings.Contains(out.Challenge.Phone.Message, "New code sent") {
		t.Fatal("successful resend was reported as a failure")
	}
}

func TestPhoneSessionExpiryStopsRetryLoop(t *testing.T) {
	client := testAuthClient(append(phoneStartExchanges(), fakeExchange{method: http.MethodPost, path: "/add-phone/send", status: 400, response: `{"error":{"code":"invalid_auth_step"}}`}))
	flow, _, err := client.Start(context.Background(), testAuthURL, Credentials{})
	if err != nil {
		t.Fatal(err)
	}
	_, err = flow.Resume(context.Background(), ChallengeResponse{PhoneNumber: "+12025550123", PhoneChannel: PhoneSMS})
	if err == nil || !strings.Contains(err.Error(), "session expired") {
		t.Fatal("expired session did not stop")
	}
}
