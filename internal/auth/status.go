package auth

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

type RateLimitWindow struct {
	UsedPercent        int   `json:"used_percent"`
	LimitWindowSeconds int64 `json:"limit_window_seconds"`
	ResetAfterSeconds  int64 `json:"reset_after_seconds"`
	ResetAt            int64 `json:"reset_at"`
}

type UsageStats struct {
	PlanType  string `json:"plan_type"`
	RateLimit struct {
		Allowed         bool             `json:"allowed"`
		LimitReached    bool             `json:"limit_reached"`
		PrimaryWindow   *RateLimitWindow `json:"primary_window"`
		SecondaryWindow *RateLimitWindow `json:"secondary_window"`
	} `json:"rate_limit"`
	Credits struct {
		HasCredits bool   `json:"has_credits"`
		Balance    string `json:"balance"`
	} `json:"credits"`
}

type SessionHealth struct {
	Email          string      `json:"email"`
	Name           string      `json:"name,omitempty"`
	PlanType       string      `json:"plan_type,omitempty"`
	AccessToken    string      `json:"-"`
	Active         bool        `json:"active"`
	Usage          *UsageStats `json:"usage,omitempty"`
	CodexUsage     string      `json:"codex_usage,omitempty"`
	CookieHeader   string      `json:"-"`
	InactiveReason string      `json:"inactive_reason,omitempty"`
}

type authSessionResp struct {
	User struct {
		Email string `json:"email"`
		Name  string `json:"name"`
	} `json:"user"`
	AccessToken string `json:"accessToken"`
	Error       string `json:"error"`
}

type chatgptMeResp struct {
	Email    string `json:"email"`
	PlanType string `json:"plan_type"`
}

func (c *Client) CheckSessionHealth(ctx context.Context, cookieHeader string) (SessionHealth, error) {
	if strings.TrimSpace(cookieHeader) == "" {
		return SessionHealth{InactiveReason: "no saved cookies"}, nil
	}
	health, err := c.fetchAuthSession(ctx, cookieHeader)
	if err != nil || !health.Active {
		return health, err
	}
	c.enrichPlanType(ctx, &health, health.CookieHeader)
	c.enrichCodexUsage(ctx, &health, health.CookieHeader)
	return health, nil
}

func (c *Client) fetchAuthSession(ctx context.Context, cookieHeader string) (SessionHealth, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.chatEndpoint()+"/api/auth/session", nil)
	if err != nil {
		return SessionHealth{}, err
	}
	c.setAuthHeaders(req, "", cookieHeader)
	resp, err := c.apiClient().Do(req)
	if err != nil {
		return SessionHealth{}, fmt.Errorf("check session: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusUnauthorized {
		return SessionHealth{InactiveReason: "session was rejected"}, nil
	}
	if resp.StatusCode != http.StatusOK {
		return SessionHealth{}, fmt.Errorf("check session: HTTP %d", resp.StatusCode)
	}
	var res authSessionResp
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponseBytes)).Decode(&res); err != nil {
		return SessionHealth{}, fmt.Errorf("decode session response: %w", err)
	}
	if res.Error != "" {
		return SessionHealth{InactiveReason: "session refresh failed"}, nil
	}
	if res.AccessToken == "" {
		return SessionHealth{InactiveReason: "session response has no access token"}, nil
	}
	return SessionHealth{
		Email:        res.User.Email,
		Name:         res.User.Name,
		AccessToken:  res.AccessToken,
		Active:       true,
		CookieHeader: mergeSessionCookies(cookieHeader, resp.Cookies()),
	}, nil
}

func (c *Client) enrichPlanType(ctx context.Context, health *SessionHealth, cookies string) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.chatEndpoint()+"/backend-api/me", nil)
	if err != nil {
		return
	}
	c.setAuthHeaders(req, health.AccessToken, cookies)
	resp, err := c.apiClient().Do(req)
	if err != nil {
		return
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return
	}
	var me chatgptMeResp
	if json.NewDecoder(io.LimitReader(resp.Body, maxResponseBytes)).Decode(&me) == nil && me.PlanType != "" {
		health.PlanType = me.PlanType
	}
}

func (c *Client) enrichCodexUsage(ctx context.Context, health *SessionHealth, cookies string) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.chatEndpoint()+"/backend-api/wham/usage", nil)
	if err != nil {
		return
	}
	c.setAuthHeaders(req, health.AccessToken, cookies)
	resp, err := c.apiClient().Do(req)
	if err != nil {
		return
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil || len(body) == 0 || len(body) > maxResponseBytes {
		return
	}
	health.CodexUsage = strings.TrimSpace(string(body))
	var u UsageStats
	if err := json.Unmarshal(body, &u); err == nil {
		health.Usage = &u
		if health.PlanType == "" && u.PlanType != "" {
			health.PlanType = u.PlanType
		}
	}
}
