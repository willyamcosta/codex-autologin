package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
)

type phoneSendRequest struct {
	Number  string       `json:"phone_number,omitempty"`
	Channel PhoneChannel `json:"channel,omitempty"`
	Code    string       `json:"code,omitempty"`
}

func (f *loginFlow) phoneAction(ctx context.Context, path, sentinelFlow string, payload phoneSendRequest) (string, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	req, err := f.newRequest(ctx, http.MethodPost, f.endpoints.Auth+"/api/accounts/"+path, bytes.NewReader(raw))
	if err != nil {
		return "", err
	}
	if err = f.phoneActionHeaders(ctx, req, sentinelFlow); err != nil {
		return "", err
	}
	resp, body, err := f.send(req)
	if err != nil {
		return "", fmt.Errorf("phone request failed; retry or change the number or delivery method: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", phoneResponseError(resp, body)
	}
	if len(bytes.TrimSpace(body)) == 0 {
		return "", nil
	}
	var next struct {
		ContinueURL string `json:"continue_url"`
	}
	if err := json.Unmarshal(body, &next); err != nil {
		return "", fmt.Errorf("OpenAI returned an unreadable phone verification response")
	}
	return next.ContinueURL, nil
}

func (f *loginFlow) phoneActionHeaders(ctx context.Context, req *http.Request, sentinelFlow string) error {
	f.setFetchHeaders(req, f.endpoints.Auth+"/phone-verification", "same-origin")
	if strings.HasSuffix(req.URL.Path, "/add-phone/send") {
		req.Header.Set("referer", f.endpoints.Auth+"/add-phone")
	}
	req.Header.Set("content-type", "application/json")
	req.Header.Set("origin", f.endpoints.Auth)
	if sentinelFlow == "" {
		return nil
	}
	token, err := f.sentinelToken(ctx, sentinelFlow)
	if err != nil {
		return err
	}
	req.Header.Set("openai-sentinel-token", token)
	return nil
}
