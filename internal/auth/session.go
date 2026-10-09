package auth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"sort"
	"strings"
)

type capturePayload struct {
	AccessToken string `json:"accessToken"`
}

func (f *loginFlow) captureSession(ctx context.Context) (Session, error) {
	sess := Session{}
	f.enrichSessionToken(ctx, &sess)
	sess.CookieHeader = f.cookieHeaderForOrigin(f.endpoints.Chat)
	sess.AuthCookieHeader = f.cookieHeaderForOrigin(f.endpoints.Auth)
	if tok, ok := f.cookieValue(f.endpoints.Chat, "__Secure-next-auth.session-token"); ok {
		sess.SessionToken = tok
	}
	return sess, nil
}

func (f *loginFlow) enrichSessionToken(ctx context.Context, sess *Session) {
	req, err := f.newRequest(ctx, http.MethodGet, f.endpoints.Chat+"/api/auth/session", nil)
	if err != nil {
		return
	}
	f.setFetchHeaders(req, f.endpoints.Chat+"/", "same-origin")
	resp, body, err := f.send(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		return
	}
	var payload capturePayload
	if json.Unmarshal(body, &payload) == nil && payload.AccessToken != "" {
		sess.AccessToken = payload.AccessToken
	}
}

func (f *loginFlow) cookieHeaderForOrigin(origin string) string {
	u, err := url.Parse(origin)
	if err != nil {
		return ""
	}
	cookies := f.jar.Cookies(u)
	parts := make([]string, 0, len(cookies))
	for _, cookie := range cookies {
		parts = append(parts, cookie.Name+"="+cookie.Value)
	}
	sort.Strings(parts)
	return strings.Join(parts, "; ")
}
