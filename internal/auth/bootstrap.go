package auth

import (
	"context"
	"fmt"
	"net/url"
	"strings"

	"github.com/google/uuid"
)

func (f *loginFlow) startOAuth(ctx context.Context, authorizeURL string) (continuationLanding, error) {
	resp, body, err := f.navigate(ctx, authorizeURL, "", f.oauthNavigationAllowed)
	if err != nil {
		return continuationLanding{}, fmt.Errorf("start oauth authorize: %w", err)
	}
	landing, err := classifyAuthLanding(resp, body, f.endpoints.Auth)
	if err != nil {
		return continuationLanding{}, err
	}
	f.initDeviceID()
	return landing, nil
}

func (f *loginFlow) initDeviceID() {
	if did, ok := f.cookieValue(f.endpoints.Auth, "oai-did"); ok {
		f.deviceID = did
		return
	}
	f.deviceID = uuid.NewString()
}

func (f *loginFlow) oauthNavigationAllowed(_, next *url.URL) bool {
	if isCallbackURL(next) {
		return false
	}
	return sameOrigin(next.String(), f.endpoints.Auth)
}

func (f *loginFlow) cookieValue(origin, name string) (string, bool) {
	parsed, err := url.Parse(origin)
	if err != nil {
		return "", false
	}
	for _, cookie := range f.jar.Cookies(parsed) {
		if cookie.Name == name {
			return cookie.Value, true
		}
	}
	return "", false
}

func isCallbackURL(u *url.URL) bool {
	if u == nil || u.Hostname() == "chatgpt.com" {
		return false
	}
	if u.Query().Get("code") != "" || u.Query().Get("error") != "" {
		return true
	}
	return strings.Contains(u.Path, "/auth/callback") || strings.Contains(u.Path, "/callback")
}
