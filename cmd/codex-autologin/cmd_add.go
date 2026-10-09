package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"codex-autologin/internal/auth"
	"codex-autologin/internal/bridge"
	"codex-autologin/internal/sentinel"
	"codex-autologin/internal/session"
)

type addOptions struct {
	email      string
	password   string
	totpSecret string
	enable2FA  bool
}

func parseAddOptions(args []string) (addOptions, []string, error) {
	var opts addOptions
	fs := flag.NewFlagSet("add", flag.ContinueOnError)
	fs.StringVar(&opts.email, "email", "", "Account email")
	fs.StringVar(&opts.password, "password", "", "Account password")
	fs.StringVar(&opts.totpSecret, "totp-secret", "", "Account TOTP secret")
	fs.BoolVar(&opts.enable2FA, "enable-2fa", false, "Enable TOTP on the account after login and save its secret")
	err := fs.Parse(args)
	return opts, fs.Args(), err
}

func handleAdd(args []string, store *session.Store, opts cliOptions) {
	addOpts, positional, err := parseAddOptions(args)
	if err == flag.ErrHelp {
		return
	}
	if err != nil {
		os.Exit(2)
	}
	email := resolveAddTargetEmail(addOpts.email, positional)
	if email == "" {
		fmt.Fprintln(os.Stderr, "error: email is required")
		os.Exit(1)
	}

	tCfg := resolveTransportConfig(opts)
	transport, err := buildTransport(tCfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	env := sentinel.DefaultEnvironment("https://auth.openai.com", bridge.DefaultUserAgent)
	client := auth.NewClientWithTransport(transport, env)

	creds := auth.Credentials{
		Email:      email,
		Password:   addOpts.password,
		TOTPSecret: addOpts.totpSecret,
	}
	sess := runInteractiveLogin(client, creds)
	if err := saveAddedAccount(client, store, sess, addOpts.enable2FA); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func saveAddedAccount(client *auth.Client, store *session.Store, sess session.Session, enable2FA bool) error {
	if err := store.Save(sess); err != nil {
		return fmt.Errorf("save account: %w", err)
	}
	fmt.Fprintf(os.Stderr, "Account %s logged in and saved.\n", sess.Email)
	if enable2FA {
		return enableAddedAccountTOTP(client, store, sess)
	}
	return nil
}

func resolveAddTargetEmail(flagVal string, args []string) string {
	if trimmed := strings.TrimSpace(flagVal); trimmed != "" {
		return trimmed
	}
	if len(args) > 0 && strings.TrimSpace(args[0]) != "" {
		return strings.TrimSpace(args[0])
	}
	return promptTerminalInput("Email: ")
}

func runInteractiveLogin(client *auth.Client, creds auth.Credentials) session.Session {
	ctx := context.Background()
	flow, outcome, err := client.Start(ctx, "", creds)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: login initiation failed: %v\n", err)
		os.Exit(1)
	}
	for !outcome.Completed() {
		outcome, creds = stepInteractiveChallenge(ctx, flow, outcome, creds)
	}
	if outcome.Session == nil {
		fmt.Fprintln(os.Stderr, "error: login completed without active session")
		os.Exit(1)
	}
	return session.Session{
		Email:            creds.Email,
		Password:         creds.Password,
		TOTPSecret:       creds.TOTPSecret,
		CookieHeader:     outcome.Session.CookieHeader,
		AuthCookieHeader: outcome.Session.AuthCookieHeader,
		AccessToken:      outcome.Session.AccessToken,
		SessionToken:     outcome.Session.SessionToken,
	}
}

func stepInteractiveChallenge(ctx context.Context, flow *auth.Flow, out auth.Outcome, c auth.Credentials) (auth.Outcome, auth.Credentials) {
	switch out.Challenge.Kind {
	case auth.ChallengePassword:
		return stepPasswordChallenge(ctx, flow, c)
	case auth.ChallengeEmailOTP:
		return stepEmailOTPChallenge(ctx, flow, c)
	case auth.ChallengeTOTP:
		return stepTOTPChallenge(ctx, flow, c)
	default:
		fmt.Fprintf(os.Stderr, "error: unsupported challenge %s\n", out.Challenge.Kind)
		os.Exit(1)
		return auth.Outcome{}, c
	}
}

func stepPasswordChallenge(ctx context.Context, flow *auth.Flow, c auth.Credentials) (auth.Outcome, auth.Credentials) {
	pass := c.Password
	if pass == "" {
		pass = promptTerminalPassword(fmt.Sprintf("Password for %s: ", c.Email))
	}
	if pass == "" {
		fmt.Fprintln(os.Stderr, "error: password is required")
		os.Exit(1)
	}
	c.Password = pass
	next, err := flow.Resume(ctx, auth.ChallengeResponse{Password: pass})
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: password verification failed: %v\n", err)
		os.Exit(1)
	}
	return next, c
}

func stepEmailOTPChallenge(ctx context.Context, flow *auth.Flow, c auth.Credentials) (auth.Outcome, auth.Credentials) {
	code := promptTerminalInput("Emailed code (blank to resend): ")
	if code == "" {
		next, err := flow.Resume(ctx, auth.ChallengeResponse{Resend: true})
		if err != nil {
			fmt.Fprintf(os.Stderr, "error resending code: %v\n", err)
		} else {
			fmt.Fprintln(os.Stderr, "Code resent. Check your inbox.")
		}
		return next, c
	}
	c.Code = code
	next, err := flow.Resume(ctx, auth.ChallengeResponse{Code: code})
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: email code validation failed: %v\n", err)
		os.Exit(1)
	}
	return next, c
}

func stepTOTPChallenge(ctx context.Context, flow *auth.Flow, c auth.Credentials) (auth.Outcome, auth.Credentials) {
	code := resolveTOTPChallengeCode(&c)
	next, err := flow.Resume(ctx, auth.ChallengeResponse{TOTPSecret: c.TOTPSecret, Code: code})
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: TOTP validation failed: %v\n", err)
		os.Exit(1)
	}
	return next, c
}

func resolveTOTPChallengeCode(c *auth.Credentials) string {
	if c.TOTPSecret != "" {
		if totpCfg, err := auth.ParseTOTP(c.TOTPSecret); err == nil {
			return totpCfg.CodeAt(time.Now())
		}
	}
	input := promptTerminalInput("TOTP code or secret: ")
	if input == "" {
		fmt.Fprintln(os.Stderr, "error: TOTP code or secret is required")
		os.Exit(1)
	}
	if totpCfg, err := auth.ParseTOTP(input); err == nil {
		c.TOTPSecret = input
		return totpCfg.CodeAt(time.Now())
	}
	return input
}
