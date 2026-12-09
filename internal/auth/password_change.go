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

type passwordChangeKind string

const (
	passwordChangeAdd   passwordChangeKind = "add"
	passwordChangeReset passwordChangeKind = "reset"
)

type passwordChangeResponse struct {
	ContinueURL string `json:"continue_url"`
}

func passwordResetSuccessURL(rawURL, authOrigin string) bool {
	target, err := url.Parse(rawURL)
	if err != nil || !sameOrigin(target.String(), authOrigin) {
		return false
	}
	return strings.TrimSuffix(target.EscapedPath(), "/") == "/reset-password/success"
}

func (c *Client) AddPassword(ctx context.Context, password string) error {
	if strings.TrimSpace(password) == "" {
		return fmt.Errorf("password is required")
	}
	flow, err := c.newFlow()
	if err != nil {
		return err
	}
	flow.initDeviceID()
	_, err = flow.changePassword(ctx, passwordChangeAdd, password)
	return err
}

func (f *loginFlow) changePassword(ctx context.Context, kind passwordChangeKind, password string) (string, error) {
	token, err := f.sentinelToken(ctx, "password_reset")
	if err != nil {
		return "", err
	}
	req, err := f.passwordChangeRequest(ctx, kind, password, token)
	if err != nil {
		return "", err
	}
	return f.sendPasswordChange(req, kind)
}

func (f *loginFlow) passwordChangeRequest(ctx context.Context, kind passwordChangeKind, password, token string) (*http.Request, error) {
	body, err := json.Marshal(passwordRequest{Password: password})
	if err != nil {
		return nil, fmt.Errorf("encode password change request: %w", err)
	}
	target := fmt.Sprintf("%s/api/accounts/password/%s", f.endpoints.Auth, kind)
	req, err := f.newRequest(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if err := f.setAuthActionHeaders(req, f.endpoints.Auth+"/reset-password/new-password", token); err != nil {
		return nil, err
	}
	return req, nil
}

func (f *loginFlow) sendPasswordChange(req *http.Request, kind passwordChangeKind) (string, error) {
	resp, raw, err := f.send(req)
	if err != nil {
		return "", fmt.Errorf("%s password: %w", kind, err)
	}
	if err := requireSuccess(resp, raw); err != nil {
		return "", err
	}
	return decodePasswordChange(raw, kind)
}

func decodePasswordChange(raw []byte, kind passwordChangeKind) (string, error) {
	var decoded passwordChangeResponse
	if err := json.Unmarshal(raw, &decoded); err != nil {
		return "", fmt.Errorf("decode %s password response: %w", kind, err)
	}
	if decoded.ContinueURL == "" {
		return "", fmt.Errorf("decode %s password response: missing continue URL", kind)
	}
	return decoded.ContinueURL, nil
}
