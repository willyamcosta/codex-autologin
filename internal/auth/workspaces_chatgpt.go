package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

type chatGPTAccountsResponse struct {
	Accounts map[string]struct {
		CanAccess bool `json:"can_access_with_session"`
		Account   struct {
			ID            string `json:"account_id"`
			Structure     string `json:"structure"`
			Name          string `json:"name"`
			PlanType      string `json:"plan_type"`
			IsDeactivated bool   `json:"is_deactivated"`
		} `json:"account"`
	} `json:"accounts"`
	Ordering []string `json:"account_ordering"`
}

func (c *Client) ListChatGPTWorkspaces(ctx context.Context, cookies, email string) ([]Workspace, error) {
	health, err := c.fetchAuthSession(ctx, cookies)
	if err != nil {
		return nil, err
	}
	if !health.Active {
		return nil, errors.New(health.InactiveReason)
	}
	if health.Email != "" && !strings.EqualFold(health.Email, email) {
		return nil, errors.New("saved session belongs to a different account")
	}
	accounts, err := c.fetchChatGPTAccounts(ctx, health.AccessToken, health.CookieHeader)
	if err != nil {
		return nil, err
	}
	return accounts.accessibleWorkspaces(), nil
}

func (c *Client) fetchChatGPTAccounts(ctx context.Context, token, cookies string) (chatGPTAccountsResponse, error) {
	endpoint := c.chatEndpoint() + "/backend-api/accounts/check/v4-2023-04-27"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return chatGPTAccountsResponse{}, err
	}
	c.setAuthHeaders(req, token, cookies)
	resp, err := c.apiClient().Do(req)
	if err != nil {
		return chatGPTAccountsResponse{}, fmt.Errorf("list ChatGPT accounts: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return chatGPTAccountsResponse{}, fmt.Errorf("list ChatGPT accounts: HTTP %d", resp.StatusCode)
	}
	var accounts chatGPTAccountsResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponseBytes)).Decode(&accounts); err != nil {
		return chatGPTAccountsResponse{}, fmt.Errorf("decode ChatGPT accounts: %w", err)
	}
	return accounts, nil
}

func (accounts chatGPTAccountsResponse) accessibleWorkspaces() []Workspace {
	workspaces := make([]Workspace, 0, len(accounts.Ordering))
	for _, id := range accounts.Ordering {
		entry, found := accounts.Accounts[id]
		if !found || !entry.CanAccess || entry.Account.IsDeactivated || entry.Account.ID == "" {
			continue
		}
		workspaces = append(workspaces, Workspace{ID: entry.Account.ID,
			Kind: entry.Account.Structure, Name: entry.Account.Name, PlanType: entry.Account.PlanType})
	}
	return workspaces
}
