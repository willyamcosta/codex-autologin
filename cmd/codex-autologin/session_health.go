package main

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"codex-autologin/internal/auth"
	"codex-autologin/internal/session"
)

type (
	sessionHealthCheck func(context.Context, string) (auth.SessionHealth, error)
	sessionLogin       func(session.Session) (session.Session, error)
)

func ensureAccountSession(ctx context.Context, store *session.Store, account session.Session, check sessionHealthCheck, login sessionLogin) error {
	health, err := check(ctx, account.CookieHeader)
	if err != nil {
		return fmt.Errorf("check saved session: %w", err)
	}
	if sessionAccountMatches(account.Email, health) {
		return saveAccountCookies(store, account, health.CookieHeader)
	}
	refreshed, err := login(account)
	if err != nil {
		return fmt.Errorf("sign in: %w", err)
	}
	return validateAndSaveAccountSession(ctx, store, account.Email, refreshed, check)
}

func validateAndSaveAccountSession(ctx context.Context, store *session.Store, email string, refreshed session.Session, check sessionHealthCheck) error {
	health, err := check(ctx, refreshed.CookieHeader)
	if err != nil {
		return fmt.Errorf("check refreshed session: %w", err)
	}
	if !health.Active {
		if health.InactiveReason != "" {
			return fmt.Errorf("sign-in did not produce an active session: %s", health.InactiveReason)
		}
		return errors.New("sign-in did not produce an active session")
	}
	if !sessionAccountMatches(email, health) || !strings.EqualFold(email, refreshed.Email) {
		return errors.New("sign-in returned a different account or no account email")
	}
	return saveAccountCookies(store, refreshed, health.CookieHeader)
}

func saveAccountCookies(store *session.Store, account session.Session, cookies string) error {
	if cookies != "" {
		account.CookieHeader = cookies
	}
	return store.Save(account)
}

func sessionAccountMatches(email string, health auth.SessionHealth) bool {
	return health.Active && strings.EqualFold(strings.TrimSpace(email), strings.TrimSpace(health.Email))
}
