package auth

import (
	"context"
	"net/http"
	"testing"
)

func TestParseTOTPRejectsUnsupportedDigits(t *testing.T) {
	for _, digits := range []string{"1", "9", "32", "1000000000"} {
		_, err := ParseTOTP("otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP&digits=" + digits)
		if err == nil {
			t.Errorf("accepted unsupported digit count %s", digits)
		}
	}
}

func TestEnrollTOTPRejectsFailedActivation(t *testing.T) {
	for _, response := range []string{`{}`, `{"success":false}`, `invalid`} {
		t.Run(response, func(t *testing.T) {
			client := testAuthClient([]fakeExchange{
				{
					method: http.MethodPost, path: "/mfa/enroll", status: http.StatusOK,
					response: `{"secret":"JBSWY3DPEHPK3PXP","session_id":"test-session"}`,
				},
				{method: http.MethodPost, path: "/activate_enrollment", status: http.StatusOK, response: response},
			})
			_, _, err := client.EnrollTOTP(context.Background(), "test-token", "")
			if err == nil {
				t.Fatal("failed activation was reported as successful")
			}
		})
	}
}
