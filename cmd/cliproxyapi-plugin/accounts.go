package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/mail"
	"net/url"
	"os/exec"
	"strings"
	"time"

	"codex-autologin/internal/auth"
	"codex-autologin/internal/bridge"
	"codex-autologin/internal/sentinel"
	"codex-autologin/internal/session"
)

const helperCommandTimeout = 2 * time.Minute

type accountSummary struct {
	Email           string    `json:"email"`
	UpdatedAt       time.Time `json:"updated_at"`
	HasPassword     bool      `json:"has_password"`
	HasTOTP         bool      `json:"has_totp"`
	HasSession      bool      `json:"has_session"`
	HasAuthSession  bool      `json:"has_auth_session"`
	KnownWorkspaces []string  `json:"-"`
}

func accountStore() (*session.Store, error) {
	if path := loadConfig().SessionFile; path != "" {
		return session.NewStore(path), nil
	}
	path, err := session.DefaultPath()
	if err != nil {
		return nil, err
	}
	return session.NewStore(path), nil
}

func listAccounts() ([]accountSummary, error) {
	store, err := accountStore()
	if err != nil {
		return nil, err
	}
	stored, err := store.List()
	if err != nil {
		return nil, err
	}
	summaries := make([]accountSummary, 0, len(stored))
	for _, account := range stored {
		summaries = append(summaries, accountSummary{Email: account.Email, UpdatedAt: account.UpdatedAt,
			HasPassword: account.Password != "", HasTOTP: account.TOTPSecret != "",
			HasSession: account.CookieHeader != "", HasAuthSession: account.AuthCookieHeader != "",
			KnownWorkspaces: account.KnownWorkspaces})
	}
	return summaries, nil
}

func accountWorkspaces(email string) ([]auth.Workspace, error) {
	workspaces, _, err := accountWorkspacesWithSource(email)
	return workspaces, err
}

func accountWorkspacesWithSource(email string) ([]auth.Workspace, bool, error) {
	store, err := accountStore()
	if err != nil {
		return nil, false, err
	}
	account, found, err := store.Load(email)
	if err != nil || !found {
		return nil, false, errors.New("saved account not found")
	}
	client, err := newAccountStatusClient()
	if err != nil {
		return cachedWorkspaces(account, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if account.CookieHeader != "" {
		workspaces, err := client.ListChatGPTWorkspaces(ctx, account.CookieHeader, email)
		if err == nil && len(workspaces) > 0 {
			return saveDiscoveredWorkspaces(store, email, workspaces)
		}
	}
	workspaces, err := client.ListWorkspaces(ctx, account.AuthCookieHeader, email)
	if err != nil || len(workspaces) == 0 {
		return cachedWorkspaces(account, err)
	}
	return saveDiscoveredWorkspaces(store, email, workspaces)
}

func saveDiscoveredWorkspaces(store *session.Store, email string, workspaces []auth.Workspace) ([]auth.Workspace, bool, error) {
	details := make([]session.WorkspaceDetails, 0, len(workspaces))
	for _, workspace := range workspaces {
		if workspace.ID == "" {
			continue
		}
		details = append(details, session.WorkspaceDetails{ID: workspace.ID, Kind: workspace.Kind,
			Name: workspace.Name, PlanType: workspace.PlanType})
	}
	if err := store.SaveWorkspaceDetails(email, details); err != nil {
		return nil, false, err
	}
	return workspaces, false, nil
}

func cachedWorkspaces(account session.Session, discoveryErr error) ([]auth.Workspace, bool, error) {
	if len(account.WorkspaceDetails) == 0 {
		return nil, false, discoveryErr
	}
	workspaces := make([]auth.Workspace, 0, len(account.WorkspaceDetails))
	for _, detail := range account.WorkspaceDetails {
		workspaces = append(workspaces, auth.Workspace{ID: detail.ID, Kind: detail.Kind,
			Name: detail.Name, PlanType: detail.PlanType})
	}
	return workspaces, true, nil
}

func accountStatus(email string) (auth.SessionHealth, error) {
	store, err := accountStore()
	if err != nil {
		return auth.SessionHealth{}, err
	}
	account, found, err := store.Load(email)
	if err != nil || !found {
		return auth.SessionHealth{}, errors.New("saved account not found")
	}
	if account.CookieHeader == "" {
		return auth.SessionHealth{Email: email, Active: false, InactiveReason: "no saved session"}, nil
	}
	client, err := newAccountStatusClient()
	if err != nil {
		return auth.SessionHealth{}, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	status, err := client.CheckSessionHealth(ctx, account.CookieHeader)
	if err != nil {
		return auth.SessionHealth{}, err
	}
	if status.Email != "" && !strings.EqualFold(status.Email, email) {
		return auth.SessionHealth{}, errors.New("saved session belongs to a different account")
	}
	status.Email = email
	return status, nil
}

func newAccountStatusClient() (*auth.Client, error) {
	transport := http.DefaultTransport
	if proxy := loadConfig().ProxyURL; proxy != "" {
		proxyURL, parseErr := url.Parse(proxy)
		if parseErr != nil {
			return nil, parseErr
		}
		clone := http.DefaultTransport.(*http.Transport).Clone()
		clone.Proxy = http.ProxyURL(proxyURL)
		transport = clone
	}
	return auth.NewClientWithTransport(transport, sentinel.DefaultEnvironment("https://auth.openai.com", bridge.DefaultUserAgent)), nil
}

func deleteAccount(email string) error {
	store, err := accountStore()
	if err != nil {
		return err
	}
	return store.Delete(email)
}

// runHelperJSON runs a non-interactive helper subcommand that prints JSON on stdout.
func runHelperJSON(subcommand, email string, target any) error {
	ctx, cancel := context.WithTimeout(context.Background(), helperCommandTimeout)
	defer cancel()
	cfg := loadConfig()
	args := append(cfg.helperGlobalArgs(), subcommand, "--json", email)
	command := exec.CommandContext(ctx, cfg.Executable, args...)
	var stdout bytes.Buffer
	command.Stdout = &stdout
	command.Stderr = io.Discard
	if err := command.Run(); err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			return errHelperMissing
		}
		return err
	}
	return json.Unmarshal(stdout.Bytes(), target)
}

var errHelperMissing = errors.New("codex-autologin executable not found")

func validEmail(email string) bool {
	address, err := mail.ParseAddress(email)
	return err == nil && address.Address == email && !strings.HasPrefix(email, "-")
}
