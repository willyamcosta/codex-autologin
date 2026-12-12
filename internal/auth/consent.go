package auth

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

var unifiedSessionRegex = regexp.MustCompile(`"id"\s*,\s*"(us_[a-zA-Z0-9_-]+)"`)

type sessionSelectResponse struct {
	ContinueURL          string                 `json:"continue_url"`
	OaiClientAuthSession *clientAuthSessionData `json:"oai-client-auth-session"`
}

type clientAuthSessionData struct {
	UnifiedSessions             []unifiedSessionEntry `json:"unified_sessions"`
	Workspaces                  []workspaceEntry      `json:"workspaces"`
	SessionID                   string                `json:"session_id"`
	Email                       string                `json:"email"`
	EmailSendPending            bool                  `json:"passwordless_email_otp_send_pending"`
	EmailVerificationMode       string                `json:"email_verification_mode"`
	PostLoginAddPassword        bool                  `json:"post_login_add_password"`
	PhoneNumber                 string                `json:"phone_number"`
	SetPhoneNumber              string                `json:"set_phone_number"`
	PhoneVerificationChannel    PhoneChannel          `json:"phone_verification_channel"`
	SetPhoneVerificationChannel PhoneChannel          `json:"set_phone_verification_channel"`
	MultiChannelAllowed         bool                  `json:"multi_channel_allowed"`
}

type unifiedSessionEntry struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Username username `json:"username"`
}

type username struct {
	Value string `json:"value"`
	Kind  string `json:"kind"`
}

type workspaceEntry struct {
	ID   string  `json:"id"`
	Kind string  `json:"kind"`
	Name *string `json:"name"`
}

type workspaceSelectResponse struct {
	ContinueURL string `json:"continue_url"`
}

func (f *loginFlow) completeCodexConsent(ctx context.Context, chooseURL *url.URL, htmlBody []byte, email, workspace string) (continuationLanding, error) {
	sessionID := f.extractUnifiedSessionID(htmlBody)
	if sessionID == "" {
		if sessData, ok := f.clientAuthSessionFromCookie(); ok {
			if len(sessData.Workspaces) > 0 {
				return f.selectWorkspaceFromData(ctx, chooseURL.String(), sessData, workspace)
			}
			if len(sessData.UnifiedSessions) > 0 {
				sessionID = f.matchSessionID(sessData.UnifiedSessions, email)
			}
		}
	}
	if sessionID == "" {
		selResp, err := f.querySessionSelect(ctx, chooseURL.String())
		if err != nil {
			return continuationLanding{}, fmt.Errorf("resolve unified session: %w", err)
		}
		if selResp.OaiClientAuthSession != nil && len(selResp.OaiClientAuthSession.Workspaces) > 0 && len(selResp.OaiClientAuthSession.UnifiedSessions) == 0 {
			return f.selectWorkspaceConsent(ctx, selResp, workspace)
		}
		if selResp.OaiClientAuthSession == nil || len(selResp.OaiClientAuthSession.UnifiedSessions) == 0 {
			return continuationLanding{}, errors.New("resolve unified session: no unified sessions or workspaces returned")
		}
		sessionID = f.matchSessionID(selResp.OaiClientAuthSession.UnifiedSessions, email)
	}
	if sessionID == "" {
		return continuationLanding{}, errors.New("requested account not found in authentication session")
	}
	return f.completeUnifiedSessionConsent(ctx, chooseURL.String(), sessionID, workspace)
}

func (f *loginFlow) selectWorkspaceFromData(ctx context.Context, referer string, data clientAuthSessionData, workspace string) (continuationLanding, error) {
	selResp := sessionSelectResponse{
		ContinueURL:          referer,
		OaiClientAuthSession: &data,
	}
	return f.selectWorkspaceConsent(ctx, selResp, workspace)
}

func (f *loginFlow) completeUnifiedSessionConsent(ctx context.Context, referer, sessionID, workspace string) (continuationLanding, error) {
	selResp, err := f.selectUnifiedSession(ctx, referer, sessionID)
	if err != nil {
		return continuationLanding{}, fmt.Errorf("select unified session: %w", err)
	}
	if selResp.ContinueURL != "" && isCallbackURLParsed(selResp.ContinueURL) {
		u, _ := url.Parse(selResp.ContinueURL)
		return continuationLanding{kind: continuationComplete, url: u}, nil
	}
	if selResp.OaiClientAuthSession != nil && len(selResp.OaiClientAuthSession.Workspaces) > 0 {
		return f.selectWorkspaceConsent(ctx, selResp, workspace)
	}
	return f.followConsentContinuation(ctx, selResp.ContinueURL)
}

func (f *loginFlow) selectWorkspaceConsent(ctx context.Context, selResp sessionSelectResponse, workspace string) (continuationLanding, error) {
	wsID, err := f.resolveWorkspaceID(selResp, workspace)
	if err != nil {
		return continuationLanding{}, fmt.Errorf("resolve workspace: %w", err)
	}
	consentURL := selResp.ContinueURL
	if consentURL == "" {
		consentURL = f.endpoints.Auth + "/sign-in-with-chatgpt/codex/consent"
	}
	callbackURL, err := f.selectWorkspace(ctx, consentURL, wsID)
	if err != nil {
		return continuationLanding{}, fmt.Errorf("select workspace: %w", err)
	}
	u, err := url.Parse(callbackURL)
	if err != nil {
		return continuationLanding{}, fmt.Errorf("parse callback: %w", err)
	}
	return continuationLanding{kind: continuationComplete, url: u}, nil
}

func (f *loginFlow) followConsentContinuation(ctx context.Context, continueURL string) (continuationLanding, error) {
	targetURL := continueURL
	if targetURL == "" {
		targetURL = f.endpoints.Auth + "/sign-in-with-chatgpt/codex/consent"
	}
	return f.followContinuation(ctx, targetURL)
}

func (f *loginFlow) extractUnifiedSessionID(htmlBody []byte) string {
	matches := unifiedSessionRegex.FindSubmatch(htmlBody)
	if len(matches) > 1 {
		return string(matches[1])
	}
	return ""
}

func (f *loginFlow) clientAuthSessionFromCookie() (clientAuthSessionData, bool) {
	raw, ok := f.cookieValue(f.endpoints.Auth, "oai-client-auth-session")
	if !ok || raw == "" {
		return clientAuthSessionData{}, false
	}
	for _, part := range strings.Split(raw, ".") {
		decoded, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(part, "="))
		if err != nil {
			continue
		}
		var data clientAuthSessionData
		if json.Unmarshal(decoded, &data) == nil && (len(data.Workspaces) > 0 || len(data.UnifiedSessions) > 0 || data.SessionID != "") {
			return data, true
		}
	}
	return clientAuthSessionData{}, false
}

func (f *loginFlow) querySessionSelect(ctx context.Context, referer string) (sessionSelectResponse, error) {
	body, _ := json.Marshal(map[string]string{"session_id": "none"})
	target := f.endpoints.Auth + "/api/accounts/session/select"
	req, err := f.newRequest(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return sessionSelectResponse{}, err
	}
	f.setFetchHeaders(req, referer, "same-origin")
	req.Header.Set("content-type", "application/json")
	req.Header.Set("accept", "application/json")
	resp, respBody, err := f.send(req)
	if err != nil {
		return sessionSelectResponse{}, err
	}
	var decoded sessionSelectResponse
	if err := json.Unmarshal(respBody, &decoded); err != nil {
		return sessionSelectResponse{}, fmt.Errorf("status %d: %w", resp.StatusCode, err)
	}
	return decoded, nil
}

func (f *loginFlow) matchSessionID(sessions []unifiedSessionEntry, email string) string {
	for _, s := range sessions {
		if email != "" && strings.EqualFold(strings.TrimSpace(s.Username.Value), strings.TrimSpace(email)) {
			return s.ID
		}
	}
	if email != "" || len(sessions) == 0 {
		return ""
	}
	return sessions[0].ID
}

func (f *loginFlow) selectUnifiedSession(ctx context.Context, referer, sessionID string) (sessionSelectResponse, error) {
	body, _ := json.Marshal(map[string]string{"session_id": sessionID})
	target := f.endpoints.Auth + "/api/accounts/session/select"
	req, err := f.newRequest(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return sessionSelectResponse{}, err
	}
	f.setFetchHeaders(req, referer, "same-origin")
	req.Header.Set("content-type", "application/json")
	req.Header.Set("accept", "application/json")
	resp, respBody, err := f.send(req)
	if err != nil {
		return sessionSelectResponse{}, err
	}
	if err := requireSuccess(resp, respBody); err != nil {
		return sessionSelectResponse{}, err
	}
	var decoded sessionSelectResponse
	if err := json.Unmarshal(respBody, &decoded); err != nil {
		return decoded, fmt.Errorf("decode session select: %w", err)
	}
	return decoded, nil
}

func (f *loginFlow) resolveWorkspaceID(selResp sessionSelectResponse, preferred string) (string, error) {
	if selResp.OaiClientAuthSession == nil || len(selResp.OaiClientAuthSession.Workspaces) == 0 {
		return "", errors.New("no workspaces found in session select response")
	}
	workspaces := selResp.OaiClientAuthSession.Workspaces
	target := strings.TrimSpace(preferred)
	if target != "" {
		return matchWorkspaceID(workspaces, target)
	}
	for _, w := range workspaces {
		if w.Kind == "personal" {
			return w.ID, nil
		}
	}
	return workspaces[0].ID, nil
}

func matchWorkspaceID(workspaces []workspaceEntry, target string) (string, error) {
	for _, w := range workspaces {
		if w.ID == target || strings.HasPrefix(w.ID, target) {
			return w.ID, nil
		}
	}
	for _, w := range workspaces {
		if workspaceMatchesKind(w.Kind, target) {
			return w.ID, nil
		}
		if w.Name != nil && strings.EqualFold(strings.TrimSpace(*w.Name), target) {
			return w.ID, nil
		}
	}
	return "", fmt.Errorf("workspace %q not found in %s", target, formatWorkspaceChoices(workspaces))
}

func workspaceMatchesKind(kind, target string) bool {
	if strings.EqualFold(kind, target) {
		return true
	}
	return strings.EqualFold(target, "team") && strings.EqualFold(kind, "organization")
}

func formatWorkspaceChoices(workspaces []workspaceEntry) string {
	parts := make([]string, 0, len(workspaces))
	for _, w := range workspaces {
		name := ""
		if w.Name != nil {
			name = *w.Name
		}
		parts = append(parts, fmt.Sprintf("%s(%s,%s)", w.ID, w.Kind, name))
	}
	return strings.Join(parts, ", ")
}

func (f *loginFlow) selectWorkspace(ctx context.Context, referer, workspaceID string) (string, error) {
	body, _ := json.Marshal(map[string]string{"workspace_id": workspaceID})
	target := f.endpoints.Auth + "/api/accounts/workspace/select"
	req, err := f.newRequest(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	f.setFetchHeaders(req, referer, "same-origin")
	req.Header.Set("content-type", "application/json")
	req.Header.Set("accept", "application/json")
	resp, respBody, err := f.send(req)
	if err != nil {
		return "", err
	}
	if err := requireSuccess(resp, respBody); err != nil {
		return "", err
	}
	var decoded workspaceSelectResponse
	if err := json.Unmarshal(respBody, &decoded); err != nil || decoded.ContinueURL == "" {
		return "", fmt.Errorf("decode workspace select continue: %w", err)
	}
	return decoded.ContinueURL, nil
}
