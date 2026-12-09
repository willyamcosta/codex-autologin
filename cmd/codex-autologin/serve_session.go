package main

import (
	"context"
	"errors"
	"fmt"
	"os"

	"codex-autologin/internal/auth"
	"codex-autologin/internal/session"
)

func prepareServeSession(ctx context.Context, store *session.Store, email string, opts cliOptions) error {
	account, found, err := store.Load(email)
	if err != nil {
		return err
	}
	if !found {
		return errors.New("selected account no longer exists")
	}
	client := buildStatusClient(opts)
	login := func(account session.Session) (session.Session, error) {
		fmt.Fprintln(os.Stderr, "Saved session is inactive. Signing in again...")
		creds := auth.Credentials{Email: account.Email, Password: account.Password, TOTPSecret: account.TOTPSecret}
		return runInteractiveLogin(client, creds).session, nil
	}
	return ensureAccountSession(ctx, store, account, client.CheckSessionHealth, login)
}
