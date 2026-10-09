package main

import (
	"sort"
	"strings"

	"codex-autologin/internal/session"
)

const sessionCookieName = "__Secure-next-auth.session-token"

func sessionCookieNames(store *session.Store) ([]string, error) {
	accounts, err := store.List()
	if err != nil {
		return nil, err
	}
	names := map[string]bool{sessionCookieName: true}
	for _, account := range accounts {
		for _, pair := range strings.Split(account.CookieHeader, ";") {
			name, _, ok := strings.Cut(strings.TrimSpace(pair), "=")
			if ok && isSessionCookieName(name) {
				names[name] = true
			}
		}
	}
	result := make([]string, 0, len(names))
	for name := range names {
		result = append(result, name)
	}
	sort.Strings(result)
	return result, nil
}

func isSessionCookieName(name string) bool {
	if name == sessionCookieName {
		return true
	}
	suffix, ok := strings.CutPrefix(name, sessionCookieName+".")
	if !ok || suffix == "" {
		return false
	}
	return strings.Trim(suffix, "0123456789") == ""
}
