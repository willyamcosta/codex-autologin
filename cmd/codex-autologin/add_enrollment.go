package main

import (
	"context"
	"fmt"
	"os"
	"strings"

	"codex-autologin/internal/auth"
	"codex-autologin/internal/session"
)

func enableAddedAccountTOTP(client *auth.Client, store *session.Store, sess session.Session) error {
	if sess.TOTPSecret != "" {
		return nil
	}
	fmt.Fprintln(os.Stderr, "Enabling 2FA (TOTP) on the account...")
	token := resolveSessionAccessToken(client, sess)
	secret, codes, err := client.EnrollTOTP(context.Background(), token, sess.CookieHeader)
	if err != nil {
		return fmt.Errorf("enable 2FA: %w", err)
	}
	return saveEnrolledFactor(store, sess, token, secret, codes)
}

func saveEnrolledFactor(store *session.Store, sess session.Session, token, secret string, codes []string) error {
	sess.TOTPSecret = secret
	if token != "" && sess.AccessToken == "" {
		sess.AccessToken = token
	}
	if len(codes) > 0 {
		fmt.Fprintf(os.Stderr, "Recovery codes: %s\n", strings.Join(codes, ", "))
	}
	if err := store.Save(sess); err != nil {
		return fmt.Errorf("2FA is enabled, but could not save its secret: %w", err)
	}
	fmt.Fprintln(os.Stderr, "2FA (TOTP) enabled successfully. Secret saved for automatic logins.")
	return nil
}

func resolveSessionAccessToken(client *auth.Client, sess session.Session) string {
	if sess.AccessToken != "" {
		return sess.AccessToken
	}
	if sess.CookieHeader == "" {
		return ""
	}
	health, err := client.CheckSessionHealth(context.Background(), sess.CookieHeader)
	if err == nil && health.AccessToken != "" {
		return health.AccessToken
	}
	return ""
}
