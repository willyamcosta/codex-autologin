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
	email       string
	password    string
	totpSecret  string
	enable2FA   bool
	addPassword bool
}

func parseAddOptions(args []string) (addOptions, []string, error) {
	var opts addOptions
	fs := flag.NewFlagSet("add", flag.ContinueOnError)
	fs.StringVar(&opts.email, "email", "", "Account email")
	fs.StringVar(&opts.password, "password", "", "Account password")
	fs.StringVar(&opts.totpSecret, "totp-secret", "", "Account TOTP secret")
	fs.BoolVar(&opts.enable2FA, "enable-2fa", false, "Enable TOTP on the account after login and save its secret")
	fs.BoolVar(&opts.addPassword, "add-password", false, "Add or reset the account password when OpenAI requires it")
	err := fs.Parse(args)
	return opts, fs.Args(), err
}

func handleAdd(args []string, store *session.Store, opts cliOptions) {
	addOpts, email := resolveAddRequest(args)
	client := newAddClient(opts)
	creds := auth.Credentials{
		Email:       email,
		Password:    resolvePassword(addOpts.password, email, store),
		TOTPSecret:  resolveTOTP(addOpts.totpSecret, email, store),
		AddPassword: addOpts.addPassword,
	}
	login := runInteractiveLogin(client, creds)
	prepareAddedPassword(&login, addOpts)
	actions := addActions{
		enable2FA: addOpts.enable2FA, addPassword: addOpts.addPassword, passwordless: login.passwordless,
	}
	if err := saveAddedAccount(client, store, login.session, actions); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func resolveAddRequest(args []string) (addOptions, string) {
	addOpts, positional, err := parseAddOptions(args)
	if err == flag.ErrHelp {
		os.Exit(0)
	}
	if err != nil {
		os.Exit(2)
	}
	email := resolveAddTargetEmail(addOpts.email, positional)
	if email == "" {
		fmt.Fprintln(os.Stderr, "error: email is required")
		os.Exit(1)
	}
	return addOpts, email
}

func newAddClient(opts cliOptions) *auth.Client {
	tCfg := resolveTransportConfig(opts)
	transport, err := buildTransport(tCfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	env := sentinel.DefaultEnvironment("https://auth.openai.com", bridge.DefaultUserAgent)
	return auth.NewClientWithTransport(transport, env)
}

func prepareAddedPassword(login *interactiveLoginResult, opts addOptions) {
	if opts.addPassword && login.passwordless && login.session.Password == "" {
		login.session.Password = promptTerminalPassword("New OpenAI password: ")
		if login.session.Password == "" {
			fmt.Fprintln(os.Stderr, "error: new password is required")
			os.Exit(1)
		}
	}
}

type addActions struct {
	enable2FA    bool
	addPassword  bool
	passwordless bool
}

func saveAddedAccount(client *auth.Client, store *session.Store, sess session.Session, actions addActions) error {
	pendingPassword := passwordToAdd(sess, actions)
	if pendingPassword != "" {
		sess.Password = ""
	}
	if err := store.Save(sess); err != nil {
		return fmt.Errorf("save account: %w", err)
	}
	fmt.Fprintf(os.Stderr, "Account %s logged in and saved.\n", sess.Email)
	if err := addAndSavePassword(client, store, &sess, pendingPassword); err != nil {
		return err
	}
	if actions.enable2FA {
		return enableAddedAccountTOTP(client, store, sess)
	}
	return nil
}

func passwordToAdd(sess session.Session, actions addActions) string {
	if actions.addPassword && actions.passwordless {
		return sess.Password
	}
	return ""
}

func addAndSavePassword(client *auth.Client, store *session.Store, sess *session.Session, password string) error {
	if password == "" {
		return nil
	}
	if err := client.AddPassword(context.Background(), password); err != nil {
		return fmt.Errorf("add password: %w", err)
	}
	sess.Password = password
	if err := store.Save(*sess); err != nil {
		return fmt.Errorf("password added but could not save account: %w", err)
	}
	fmt.Fprintln(os.Stderr, "Password added and saved.")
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

type interactiveLoginResult struct {
	session      session.Session
	passwordless bool
}

func runInteractiveLogin(client *auth.Client, creds auth.Credentials) interactiveLoginResult {
	ctx := context.Background()
	flow, outcome := startInteractiveLogin(ctx, client, creds)
	outcome, creds, sawEmailOTP := completeInteractiveLogin(ctx, flow, outcome, creds)
	return interactiveLoginResult{
		session: storedSession(outcome, creds), passwordless: sawEmailOTP && !flow.UsedPassword(),
	}
}

func startInteractiveLogin(ctx context.Context, client *auth.Client, creds auth.Credentials) (*auth.Flow, auth.Outcome) {
	flow, outcome, err := client.Start(ctx, "", creds)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: login initiation failed: %v\n", err)
		os.Exit(1)
	}
	return flow, outcome
}

func completeInteractiveLogin(ctx context.Context, flow *auth.Flow, outcome auth.Outcome, creds auth.Credentials) (auth.Outcome, auth.Credentials, bool) {
	phone := &phonePrompter{}
	defer phone.Close()
	sawEmailOTP := false
	for !outcome.Completed() {
		sawEmailOTP = sawEmailOTP || outcome.Challenge.Kind == auth.ChallengeEmailOTP
		outcome, creds = stepInteractiveChallenge(ctx, flow, outcome, creds, phone)
	}
	return outcome, creds, sawEmailOTP
}

func storedSession(outcome auth.Outcome, creds auth.Credentials) session.Session {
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

func stepInteractiveChallenge(ctx context.Context, flow *auth.Flow, out auth.Outcome, c auth.Credentials, phone *phonePrompter) (auth.Outcome, auth.Credentials) {
	switch out.Challenge.Kind {
	case auth.ChallengePassword:
		return stepPasswordChallenge(ctx, flow, c)
	case auth.ChallengeEmailOTP:
		return stepEmailOTPChallenge(ctx, flow, c)
	case auth.ChallengeTOTP:
		return stepTOTPChallenge(ctx, flow, c)
	case auth.ChallengePhone, auth.ChallengePhoneOTP:
		return stepPhoneChallenge(ctx, flow, out.Challenge, c, phone)
	case auth.ChallengePasswordReset:
		return stepPasswordResetChallenge(ctx, flow, c)
	default:
		fmt.Fprintf(os.Stderr, "error: unsupported challenge %s\n", out.Challenge.Kind)
		os.Exit(1)
		return auth.Outcome{}, c
	}
}

func stepPasswordResetChallenge(ctx context.Context, flow *auth.Flow, c auth.Credentials) (auth.Outcome, auth.Credentials) {
	if !c.AddPassword {
		fmt.Fprintln(os.Stderr, "error: OpenAI requires a password reset; rerun add with --add-password")
		os.Exit(1)
	}
	password := requiredNewPassword(c.Password)
	c.Password = password
	next, err := flow.Resume(ctx, auth.ChallengeResponse{Password: password})
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: password reset failed: %v\n", err)
		os.Exit(1)
	}
	return next, c
}

func requiredNewPassword(password string) string {
	if password == "" {
		password = promptTerminalPassword("New OpenAI password: ")
	}
	if password != "" {
		return password
	}
	fmt.Fprintln(os.Stderr, "error: new password is required")
	os.Exit(1)
	return ""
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
	code, ok := readTerminalInput("Emailed code (blank to resend): ")
	if !ok {
		fmt.Fprintln(os.Stderr, "error: email code input ended")
		os.Exit(1)
	}
	if code == "" {
		return resendEmailOTP(ctx, flow, c)
	}
	return submitEmailOTP(ctx, flow, c, code)
}

func resendEmailOTP(ctx context.Context, flow *auth.Flow, c auth.Credentials) (auth.Outcome, auth.Credentials) {
	next, err := flow.Resume(ctx, auth.ChallengeResponse{Resend: true})
	if err != nil {
		fmt.Fprintf(os.Stderr, "error resending code: %v\n", err)
	} else {
		fmt.Fprintln(os.Stderr, "Code resent. Check your inbox.")
	}
	return next, c
}

func submitEmailOTP(ctx context.Context, flow *auth.Flow, c auth.Credentials, code string) (auth.Outcome, auth.Credentials) {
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
