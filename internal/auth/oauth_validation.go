package auth

import (
	"errors"
	"net"
	"net/url"
)

func ValidateOAuthURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || !sameOrigin(raw, productionEndpoints.Auth) || u.User != nil || u.Fragment != "" {
		return errors.New("authorize URL must use https://auth.openai.com")
	}
	if u.Path != "/oauth/authorize" && u.Path != "/authorize" {
		return errors.New("unsupported OAuth authorization endpoint")
	}
	return validateOAuthParameters(u.Query())
}

func validateOAuthParameters(query url.Values) error {
	for _, key := range []string{"client_id", "redirect_uri", "response_type", "state"} {
		if len(query[key]) != 1 || query.Get(key) == "" {
			return errors.New("OAuth request requires one nonempty " + key)
		}
	}
	if query.Get("response_type") != "code" {
		return errors.New("OAuth response_type must be code")
	}
	u, err := url.Parse(query.Get("redirect_uri"))
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" {
		return errors.New("invalid OAuth redirect_uri")
	}
	if u.Scheme != "https" && (u.Scheme != "http" || !isLoopbackHost(u.Hostname())) {
		return errors.New("OAuth redirect_uri requires HTTPS or HTTP loopback")
	}
	return nil
}

func isLoopbackHost(host string) bool {
	return host == "localhost" || net.ParseIP(host).IsLoopback()
}

func (f *Flow) validateCallback(callback *url.URL) error {
	authorize, err := url.Parse(f.authURL)
	if err != nil || authorize == nil {
		return errors.New("invalid OAuth request")
	}
	expected, err := url.Parse(authorize.Query().Get("redirect_uri"))
	if err != nil || !callbackDestinationMatches(callback, expected) {
		return errors.New("OAuth callback destination does not match redirect_uri")
	}
	return validateCallbackParameters(callback.Query(), authorize.Query().Get("state"))
}

func callbackDestinationMatches(actual, expected *url.URL) bool {
	if actual == nil || expected == nil || actual.User != nil || actual.Fragment != "" {
		return false
	}
	if actual.Scheme != expected.Scheme || actual.Host != expected.Host || actual.Path != expected.Path {
		return false
	}
	for key, values := range expected.Query() {
		if actual.Query().Get(key) != values[0] {
			return false
		}
	}
	return true
}

func validateCallbackParameters(query url.Values, state string) error {
	if state == "" || len(query["state"]) != 1 || query.Get("state") != state {
		return errors.New("OAuth callback state does not match request")
	}
	if query.Has("error") {
		return errors.New("OAuth authorization was rejected")
	}
	if len(query["code"]) != 1 || query.Get("code") == "" {
		return errors.New("OAuth callback has no unique authorization code")
	}
	return nil
}
