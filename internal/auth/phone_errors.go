package auth

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

type PhoneVerificationError struct {
	Message      string
	RetryAt      time.Time
	SessionEnded bool
}

func (err *PhoneVerificationError) Error() string { return err.Message }

var phoneErrorMessages = map[string]string{
	"phone_number_in_use":      "This phone number is already in use. Choose a different number.",
	"phone_account_conflict":   "This phone number is linked to another account. Choose a different number.",
	"phone_recently_used":      "This phone number was recently used. Try later or choose a different number.",
	"phone_max_usage_exceeded": "This phone number is already linked to the maximum number of accounts. Choose a different number.",
	"voip_phone_disallowed":    "OpenAI does not accept this virtual phone number. Choose a mobile number.",
	"landline_disallowed":      "This number is a landline. Choose a mobile number.",
	"landline_not_supported":   "This number is a landline. Choose a mobile number.",
	"phone_carrier_unknown":    "OpenAI does not support this phone number. Choose a different number.",
	"invalid_phone_number":     "OpenAI rejected the phone number. Check its country and number.",
	"wrong_phone_otp_code":     "That phone code is incorrect. Try again, resend, or change the number.",
	"expired_code":             "That phone code has expired. Request a new code.",
	"incorrect_code":           "That phone code is incorrect. Try again or resend.",
	"rate_limit_exceeded":      "Too many phone verification requests. Wait before trying again.",
	"max_verify_attempts":      "Too many verification attempts. Wait or change the number.",
	"max_check_attempts":       "Too many incorrect codes. Wait or change the number.",
	"fraud_guard":              "OpenAI could not send the code. Try another delivery method or number.",
	"verify_geo_block":         "OpenAI does not allow verification for this number or region. Choose another number.",
	"unsupported_channel":      "This delivery method is not available for this number. Choose another method.",
}

func phoneResponseError(resp *http.Response, raw []byte) error {
	var decoded struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	_ = json.Unmarshal(raw, &decoded)
	code := strings.ToLower(decoded.Error.Code)
	message := phoneErrorMessages[code]
	if message == "" {
		message = phoneStatusMessage(resp.StatusCode)
	}
	ended := code == "invalid_auth_step" || code == "invalid_state" || code == "preauth_cookie_invalid"
	if ended {
		message = "The phone verification session expired. Start login again."
	}
	return &PhoneVerificationError{Message: message, RetryAt: phoneRetryAt(resp.Header.Get("Retry-After")), SessionEnded: ended}
}

func phoneStatusMessage(status int) string {
	switch status {
	case http.StatusUnauthorized:
		return "That phone code was rejected. Try again or request a new code."
	case http.StatusTooManyRequests:
		return "Too many phone requests. Wait before trying again."
	default:
		return fmt.Sprintf("OpenAI could not complete phone verification (HTTP %d). Retry or change the number or delivery method.", status)
	}
}

func phoneRetryAt(value string) time.Time {
	if seconds, err := strconv.Atoi(value); err == nil && seconds > 0 {
		return time.Now().Add(time.Duration(seconds) * time.Second)
	}
	deadline, _ := http.ParseTime(value)
	return deadline
}
