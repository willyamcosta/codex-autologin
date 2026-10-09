package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

type enrollRequest struct {
	FactorType string `json:"factor_type"`
}

type enrollResponse struct {
	Secret    string `json:"secret"`
	SessionID string `json:"session_id"`
	Factor    struct {
		ID string `json:"id"`
	} `json:"factor"`
}

type activateRequest struct {
	Code       string `json:"code"`
	FactorType string `json:"factor_type"`
	SessionID  string `json:"session_id"`
}

type activateResponse struct {
	Success       bool     `json:"success"`
	RecoveryCodes []string `json:"recovery_codes"`
}

func (c *Client) EnrollTOTP(ctx context.Context, accessToken, cookieHeader string) (string, []string, error) {
	if strings.TrimSpace(accessToken) == "" {
		return "", nil, errors.New("access token is required for 2FA enrollment")
	}
	enrolled, err := c.requestEnrollment(ctx, accessToken, cookieHeader)
	if err != nil {
		return "", nil, err
	}
	totpCfg, err := ParseTOTP(enrolled.Secret)
	if err != nil {
		return "", nil, fmt.Errorf("parse enrolled secret: %w", err)
	}
	code := totpCfg.CodeAt(time.Now())
	codes, err := c.activateEnrollment(ctx, enrolled.SessionID, code, accessToken, cookieHeader)
	if err != nil {
		return "", nil, err
	}
	return enrolled.Secret, codes, nil
}

func (c *Client) requestEnrollment(ctx context.Context, token, cookies string) (enrollResponse, error) {
	target := c.chatEndpoint() + "/backend-api/accounts/mfa/enroll"
	body, _ := json.Marshal(enrollRequest{FactorType: "totp"})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return enrollResponse{}, err
	}
	c.setAuthHeaders(req, token, cookies)
	resp, err := c.apiClient().Do(req)
	if err != nil {
		return enrollResponse{}, fmt.Errorf("enroll request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return enrollResponse{}, fmt.Errorf("enroll HTTP %d", resp.StatusCode)
	}
	var enrolled enrollResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponseBytes)).Decode(&enrolled); err != nil || enrolled.Secret == "" {
		return enrollResponse{}, errors.New("empty secret from mfa enroll")
	}
	return enrolled, nil
}

func (c *Client) activateEnrollment(ctx context.Context, sessionID, code, token, cookies string) ([]string, error) {
	target := c.chatEndpoint() + "/backend-api/accounts/mfa/user/activate_enrollment"
	body, _ := json.Marshal(activateRequest{Code: code, FactorType: "totp", SessionID: sessionID})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	c.setAuthHeaders(req, token, cookies)
	resp, err := c.apiClient().Do(req)
	if err != nil {
		return nil, fmt.Errorf("activate request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("activate HTTP %d", resp.StatusCode)
	}
	var res activateResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponseBytes)).Decode(&res); err != nil {
		return nil, fmt.Errorf("decode enrollment activation: %w", err)
	}
	if !res.Success {
		return nil, errors.New("2FA enrollment activation was not successful")
	}
	return res.RecoveryCodes, nil
}

func (c *Client) setAuthHeaders(req *http.Request, token, cookies string) {
	req.Header.Set("accept", "application/json")
	req.Header.Set("content-type", "application/json")
	origin := c.chatEndpoint()
	req.Header.Set("origin", origin)
	req.Header.Set("referer", origin+"/")
	req.Header.Set("sec-fetch-dest", "empty")
	req.Header.Set("sec-fetch-mode", "cors")
	req.Header.Set("sec-fetch-site", "same-origin")
	ua := c.userAgent()
	req.Header.Set("user-agent", ua)
	if major := chromiumMajor(ua); major != "" {
		req.Header.Set("sec-ch-ua", fmt.Sprintf(`"Not(A:Brand";v="99", "Google Chrome";v="%s", "Chromium";v="%s"`, major, major))
	}
	req.Header.Set("sec-ch-ua-mobile", "?0")
	req.Header.Set("sec-ch-ua-platform", `"Linux"`)
	if token != "" {
		req.Header.Set("authorization", "Bearer "+token)
	}
	if cookies != "" {
		req.Header.Set("cookie", cookies)
	}
}

func (c *Client) chatEndpoint() string {
	if c.endpoints.Chat != "" {
		return c.endpoints.Chat
	}
	return "https://chatgpt.com"
}

func (c *Client) userAgent() string {
	if c.environment.UserAgent != "" {
		return c.environment.UserAgent
	}
	return "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36"
}
