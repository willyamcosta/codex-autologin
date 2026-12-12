package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

func mfaChallengePage(target *url.URL, authOrigin string) bool {
	if target == nil || !sameOrigin(target.String(), authOrigin) {
		return false
	}
	return strings.HasPrefix(strings.TrimSuffix(target.EscapedPath(), "/"), "/mfa-challenge/")
}

func mfaFactorID(mfaURL *url.URL) string {
	segments := strings.Split(strings.Trim(mfaURL.EscapedPath(), "/"), "/")
	last := segments[len(segments)-1]
	if last == "mfa-challenge" {
		return ""
	}
	return last
}

func (f *loginFlow) verifyTOTP(ctx context.Context, factorID, code, referer string) (string, error) {
	body, err := json.Marshal(mfaVerifyRequest{ID: factorID, Type: "totp", Code: code})
	if err != nil {
		return "", fmt.Errorf("encode mfa request: %w", err)
	}
	target := f.endpoints.Auth + "/api/accounts/mfa/verify"
	req, err := f.newRequest(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	f.setFetchHeaders(req, referer, "same-origin")
	req.Header.Set("accept", "application/json")
	req.Header.Set("content-type", "application/json")
	req.Header.Set("origin", f.endpoints.Auth)
	return f.decodeMFAResponse(req)
}

func (f *loginFlow) decodeMFAResponse(req *http.Request) (string, error) {
	resp, body, err := f.send(req)
	if err != nil {
		return "", fmt.Errorf("mfa request: %w", err)
	}
	if err := requireSuccess(resp, body); err != nil {
		return "", err
	}
	var decoded passwordResponse
	if err := json.Unmarshal(body, &decoded); err != nil || decoded.ContinueURL == "" {
		return "", fmt.Errorf("decode mfa response: %w", err)
	}
	return decoded.ContinueURL, nil
}

func (f *loginFlow) codeForTOTPResponse(response ChallengeResponse) (string, *totpConfig, error) {
	if code := strings.TrimSpace(response.Code); code != "" {
		return code, nil, nil
	}
	cfg, err := parseTOTP(response.TOTPSecret)
	if err != nil {
		return "", nil, err
	}
	if cfg == nil {
		return "", nil, fmt.Errorf("2FA code or secret is required")
	}
	return cfg.CodeAt(f.now()), cfg, nil
}
