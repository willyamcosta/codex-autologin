package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/google/uuid"
)

func (f *loginFlow) verifyEmailOTP(ctx context.Context, code string) (string, error) {
	trimmed := strings.TrimSpace(code)
	if len(trimmed) != 6 || strings.Trim(trimmed, "0123456789") != "" {
		return "", fmt.Errorf("expected 6-digit email otp")
	}
	token, err := f.sentinelToken(ctx, "email_otp_validate")
	if err != nil {
		return "", err
	}
	body, err := json.Marshal(emailOTPRequest{Code: trimmed})
	if err != nil {
		return "", fmt.Errorf("encode email otp request: %w", err)
	}
	target := f.endpoints.Auth + "/api/accounts/email-otp/validate"
	req, err := f.newRequest(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	if err := f.setEmailOTPHeaders(req, token); err != nil {
		return "", err
	}
	return f.decodeEmailOTPResponse(req)
}

func (f *loginFlow) setEmailOTPHeaders(req *http.Request, token string) error {
	invocationID, err := uuid.NewRandom()
	if err != nil {
		return fmt.Errorf("generate invocation id: %w", err)
	}
	navigationID, err := uuid.NewRandom()
	if err != nil {
		return fmt.Errorf("generate navigation id: %w", err)
	}
	f.setFetchHeaders(req, f.endpoints.Auth+"/email-verification", "same-origin")
	req.Header.Set("content-type", "application/json")
	req.Header.Set("openai-sentinel-token", token)
	req.Header.Set("x-access-flow-invocation-id", invocationID.String())
	req.Header.Set("x-openai-document-navigation-id", navigationID.String())
	return nil
}

func (f *loginFlow) decodeEmailOTPResponse(req *http.Request) (string, error) {
	resp, body, err := f.send(req)
	if err != nil {
		return "", fmt.Errorf("email otp request: %w", err)
	}
	if err := requireSuccess(resp, body); err != nil {
		return "", err
	}
	var decoded emailOTPResponse
	if err := json.Unmarshal(body, &decoded); err != nil || decoded.ContinueURL == "" {
		return "", fmt.Errorf("decode email otp response: %w", err)
	}
	return decoded.ContinueURL, nil
}

func (f *loginFlow) resendEmailOTP(ctx context.Context) error {
	target := f.endpoints.Auth + "/api/accounts/email-otp/resend"
	req, err := f.newRequest(ctx, http.MethodPost, target, nil)
	if err != nil {
		return err
	}
	f.setFetchHeaders(req, f.endpoints.Auth+"/email-verification", "same-origin")
	resp, body, err := f.send(req)
	if err != nil {
		return fmt.Errorf("resend email otp: %w", err)
	}
	return requireSuccess(resp, body)
}
