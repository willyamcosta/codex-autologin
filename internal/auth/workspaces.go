package auth

import (
	"context"
	"errors"
	"strings"
)

type Workspace struct {
	ID       string `json:"id"`
	Kind     string `json:"kind"`
	Name     string `json:"name,omitempty"`
	PlanType string `json:"plan_type,omitempty"`
}

func (c *Client) ListWorkspaces(ctx context.Context, authCookies, email string) ([]Workspace, error) {
	if strings.TrimSpace(authCookies) == "" {
		return nil, errors.New("no saved authentication session")
	}
	if err := c.PopulateCookies(c.endpoints.Auth, authCookies); err != nil {
		return nil, err
	}
	flow, err := c.newFlow()
	if err != nil {
		return nil, err
	}
	if data, ok := flow.clientAuthSessionFromCookie(); ok {
		if len(data.UnifiedSessions) > 0 {
			return flow.workspacesForAccount(ctx, data, email)
		}
		if len(data.Workspaces) > 0 {
			return publicWorkspaces(data.Workspaces), nil
		}
	}
	selected, err := flow.querySessionSelect(ctx, c.endpoints.Auth+"/")
	if err != nil || selected.OaiClientAuthSession == nil {
		return nil, errors.New("could not discover workspaces")
	}
	return flow.workspacesForAccount(ctx, *selected.OaiClientAuthSession, email)
}

func (f *loginFlow) workspacesForAccount(ctx context.Context, data clientAuthSessionData, email string) ([]Workspace, error) {
	if len(data.UnifiedSessions) > 0 {
		id := f.matchSessionID(data.UnifiedSessions, email)
		if id == "" {
			return nil, errors.New("saved account was not found in authentication session")
		}
		selected, err := f.selectUnifiedSession(ctx, f.endpoints.Auth+"/", id)
		if err != nil || selected.OaiClientAuthSession == nil {
			return nil, errors.New("could not discover account workspaces")
		}
		return publicWorkspaces(selected.OaiClientAuthSession.Workspaces), nil
	}
	return publicWorkspaces(data.Workspaces), nil
}

func publicWorkspaces(entries []workspaceEntry) []Workspace {
	workspaces := make([]Workspace, 0, len(entries))
	for _, entry := range entries {
		item := Workspace{ID: entry.ID, Kind: entry.Kind}
		if entry.Name != nil {
			item.Name = *entry.Name
		}
		workspaces = append(workspaces, item)
	}
	return workspaces
}
