package auth

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/google/uuid"
)

type csrfResponse struct {
	CSRFToken string `json:"csrfToken"`
}

type signinOpenAIResponse struct {
	URL string `json:"url"`
}

func (f *loginFlow) bootstrapChatGPT(ctx context.Context, email string) (string, error) {
	if err := f.visitChatGPTLogin(ctx); err != nil {
		return "", err
	}
	f.initChatGPTDeviceID()
	csrfToken, err := f.fetchCSRFToken(ctx)
	if err != nil {
		return "", err
	}
	passURL, err := f.postSignInOpenAI(ctx, csrfToken, email)
	if err != nil {
		return "", err
	}
	landingURL, err := f.visitLandingPage(ctx, passURL)
	if err != nil {
		return "", err
	}
	f.syncDeviceID()
	return landingURL, nil
}

func (f *loginFlow) initChatGPTDeviceID() {
	if did, ok := f.cookieValue(f.endpoints.Chat, "oai-did"); ok && did != "" {
		f.deviceID = did
		return
	}
	if f.deviceID == "" {
		f.deviceID = uuid.NewString()
	}
}

func (f *loginFlow) syncDeviceID() {
	if did, ok := f.cookieValue(f.endpoints.Auth, "oai-did"); ok && did != "" {
		f.deviceID = did
	}
}

func (f *loginFlow) visitLandingPage(ctx context.Context, passURL string) (string, error) {
	resp, body, err := f.navigate(ctx, passURL, f.endpoints.Chat+"/auth/login", f.chatgptNavigationAllowed)
	if err != nil {
		return "", fmt.Errorf("visit landing page: %w", err)
	}
	if err := requireSuccess(resp, body); err != nil {
		return "", err
	}
	return resp.Request.URL.String(), nil
}

func (f *loginFlow) visitChatGPTLogin(ctx context.Context) error {
	resp, body, err := f.navigate(ctx, f.endpoints.Chat+"/auth/login", "", f.chatgptNavigationAllowed)
	if err != nil {
		return fmt.Errorf("visit chatgpt login: %w", err)
	}
	return requireSuccess(resp, body)
}

func (f *loginFlow) fetchCSRFToken(ctx context.Context) (string, error) {
	req, err := f.newRequest(ctx, http.MethodGet, f.endpoints.Chat+"/api/auth/csrf", nil)
	if err != nil {
		return "", err
	}
	f.setFetchHeaders(req, f.endpoints.Chat+"/auth/login", "same-origin")
	resp, body, err := f.send(req)
	if err != nil {
		return "", fmt.Errorf("fetch csrf: %w", err)
	}
	if err := requireSuccess(resp, body); err != nil {
		return "", err
	}
	var res csrfResponse
	if err := json.Unmarshal(body, &res); err != nil || res.CSRFToken == "" {
		return "", fmt.Errorf("decode csrf token: %w", err)
	}
	return res.CSRFToken, nil
}

func (f *loginFlow) postSignInOpenAI(ctx context.Context, csrfToken, email string) (string, error) {
	req, err := f.buildSignInRequest(ctx, csrfToken, email)
	if err != nil {
		return "", err
	}
	resp, body, err := f.send(req)
	if err != nil {
		return "", fmt.Errorf("signin openai: %w", err)
	}
	if loc := resp.Header.Get("Location"); loc != "" {
		return loc, nil
	}
	var signin signinOpenAIResponse
	if err := json.Unmarshal(body, &signin); err == nil && signin.URL != "" {
		return signin.URL, nil
	}
	return f.endpoints.Auth + "/log-in/password", nil
}

func (f *loginFlow) buildSignInRequest(ctx context.Context, csrfToken, email string) (*http.Request, error) {
	loggingID, err := uuid.NewRandom()
	if err != nil {
		return nil, fmt.Errorf("generate logging id: %w", err)
	}
	q := url.Values{
		"auth_session_logging_id": {loggingID.String()},
		"ext-oai-did":             {f.deviceID},
		"login_hint":              {email},
		"prompt":                  {"login"},
		"screen_hint":             {"login"},
	}
	if f.passwordSetupRequested {
		q.Set("post_login_add_password", "true")
	}
	target := f.endpoints.Chat + "/api/auth/signin/openai?" + q.Encode()
	form := url.Values{
		"callbackUrl": {f.endpoints.Chat + "/"},
		"csrfToken":   {csrfToken},
		"json":        {"true"},
	}
	req, err := f.newRequest(ctx, http.MethodPost, target, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	f.setFetchHeaders(req, f.endpoints.Chat+"/auth/login", "same-origin")
	req.Header.Set("content-type", "application/x-www-form-urlencoded")
	req.Header.Set("origin", f.endpoints.Chat)
	return req, nil
}

func (f *loginFlow) completeChatGPTSession(ctx context.Context, continueURL string) error {
	resp, _, err := f.navigate(ctx, continueURL, f.endpoints.Auth+"/", f.chatgptNavigationAllowed)
	if err != nil {
		return fmt.Errorf("complete chatgpt session: %w", err)
	}
	if resp.StatusCode >= 400 {
		return fmt.Errorf("chatgpt session completion status: %d", resp.StatusCode)
	}
	if sameOrigin(resp.Request.URL.String(), f.endpoints.Auth) && resp.Request.URL.Path == "/workspace" {
		return f.completeChatGPTWorkspace(ctx, resp.Request.URL)
	}
	return nil
}

func (f *loginFlow) completeChatGPTWorkspace(ctx context.Context, landing *url.URL) error {
	data, ok := f.clientAuthSessionFromCookie()
	if !ok || len(data.Workspaces) == 0 {
		selected, err := f.querySessionSelect(ctx, landing.String())
		if err != nil {
			return fmt.Errorf("chatgpt workspace selection: %w", err)
		}
		if selected.OaiClientAuthSession == nil {
			return fmt.Errorf("chatgpt workspace selection: no workspaces in authentication session")
		}
		data = *selected.OaiClientAuthSession
	}
	id, err := f.resolveWorkspaceID(sessionSelectResponse{OaiClientAuthSession: &data}, "")
	if err != nil {
		return fmt.Errorf("chatgpt workspace selection: %w", err)
	}
	target, err := f.selectWorkspace(ctx, landing.String(), id)
	if err != nil {
		return fmt.Errorf("chatgpt workspace selection: %w", err)
	}
	next, err := landing.Parse(target)
	if err != nil || (!sameOrigin(next.String(), f.endpoints.Auth) && !sameOrigin(next.String(), f.endpoints.Chat)) {
		return fmt.Errorf("chatgpt workspace selection returned an invalid destination")
	}
	resp, _, err := f.navigate(ctx, next.String(), landing.String(), f.chatgptNavigationAllowed)
	if err != nil {
		return fmt.Errorf("complete chatgpt workspace: %w", err)
	}
	if resp.StatusCode >= 400 {
		return fmt.Errorf("chatgpt workspace completion status: %d", resp.StatusCode)
	}
	return nil
}
