package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"golang.org/x/term"

	"codex-autologin/internal/auth"
	"codex-autologin/internal/bridge"
	"codex-autologin/internal/session"
)

type cliOptions struct {
	authURL      string
	email        string
	password     string
	totpSecret   string
	otpCode      string
	workspace    string
	sessionFile  string
	noCache      bool
	freshSession bool
	jsonOutput   bool
	rawOutput    bool
	codeOnly     bool
	proxy        string
	insecure     bool
	caCert       string
}

func main() {
	loadEnv()
	opts, cmdName, args := parseFlags()
	store := resolveStore(opts.sessionFile)
	if dispatchCommand(cmdName, args, store, opts) {
		return
	}
	runOAuthBridge(opts, args, store)
}

func dispatchCommand(cmdName string, args []string, store *session.Store, opts cliOptions) bool {
	switch cmdName {
	case "add":
		handleAdd(args, store, opts)
		return true
	case "list":
		handleList(store)
		return true
	case "delete":
		handleDelete(args, store)
		return true
	case "status":
		handleStatus(args, store, opts)
		return true
	case "serve":
		handleServe(args, store, opts)
		return true
	case "userscript":
		handleUserscript(args, opts)
		return true
	case "2fa", "totp":
		handle2FA(args, store, opts)
		return true
	case "accounts":
		return dispatchAccountsAlias(args, store, opts)
	case "help":
		printUsage()
		return true
	default:
		return false
	}
}

func dispatchAccountsAlias(args []string, store *session.Store, opts cliOptions) bool {
	if len(args) == 0 {
		handleList(store)
		return true
	}
	return dispatchCommand(args[0], args[1:], store, opts)
}

func runOAuthBridge(opts cliOptions, args []string, store *session.Store) {
	phone := &phonePrompter{}
	defer phone.Close()
	tCfg := resolveTransportConfig(opts)
	transport, err := buildTransport(tCfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	authURL := resolveAuthURL(opts.authURL, args)
	if authURL == "" {
		printUsage()
		return
	}
	email := resolveEmail(opts.email, authURL, store)
	password := resolvePassword(opts.password, email, store)
	totp := resolveTOTP(opts.totpSecret, email, store)
	otp := resolveOTP(opts.otpCode)
	workspace := resolveWorkspace(opts.workspace)
	req := bridge.Request{
		AuthURL: authURL,
		Credentials: auth.Credentials{
			Email:      email,
			Password:   password,
			TOTPSecret: totp,
			Code:       otp,
			Workspace:  workspace,
		},
		Store:        store,
		NoCache:      opts.noCache,
		FreshSession: opts.freshSession,
		Transport:    transport,
		PromptTOTP:   promptTwoFactorInput,
		PromptPhone:  phone.Prompt,
		PromptEmailOT: func(dest string) (string, error) {
			code := promptTerminalInput(fmt.Sprintf("Email OTP for %s (%s): ", email, dest))
			if code == "" {
				return "", fmt.Errorf("email otp required: %s", dest)
			}
			return code, nil
		},
		PromptPassword: func(string) (string, error) {
			password := promptTerminalPassword(fmt.Sprintf("Password for %s: ", email))
			if password == "" {
				return "", fmt.Errorf("password required")
			}
			return password, nil
		},
	}
	res, err := bridge.Execute(context.Background(), req)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	notifyLocalListener(res.CallbackURL)
	outputResult(res, opts)
}

func parseFlags() (cliOptions, string, []string) {
	opts := cliOptions{}
	flag.Usage = printUsage
	flag.StringVar(&opts.authURL, "url", "", "Codex / OpenAI OAuth authorize URL")
	flag.StringVar(&opts.authURL, "u", "", "Alias for --url")
	flag.StringVar(&opts.email, "email", "", "Account email address")
	flag.StringVar(&opts.email, "e", "", "Alias for --email")
	flag.StringVar(&opts.password, "password", "", "Account password")
	flag.StringVar(&opts.password, "p", "", "Alias for --password")
	flag.StringVar(&opts.totpSecret, "totp-secret", "", "Account TOTP base32 secret or otpauth URI")
	flag.StringVar(&opts.totpSecret, "t", "", "Alias for --totp-secret")
	flag.StringVar(&opts.otpCode, "otp", "", "Email verification OTP or 2FA authenticator code")
	flag.StringVar(&opts.workspace, "workspace", "", "Preferred workspace ID, kind (personal/team), or name")
	flag.StringVar(&opts.workspace, "w", "", "Alias for --workspace")
	flag.StringVar(&opts.sessionFile, "session-file", "", "Custom path for persistent session storage")
	flag.BoolVar(&opts.noCache, "no-cache", false, "Disable reading or writing cached session")
	flag.BoolVar(&opts.freshSession, "fresh-session", false, "Ignore saved cookies and save the new session")
	flag.BoolVar(&opts.jsonOutput, "json", false, "Output auth response as structured JSON")
	flag.BoolVar(&opts.rawOutput, "raw", false, "Print raw callback URL to stdout")
	flag.BoolVar(&opts.codeOnly, "code", false, "Print only authorization code to stdout")
	flag.StringVar(&opts.proxy, "proxy", "", "HTTP/HTTPS proxy URL")
	flag.BoolVar(&opts.insecure, "insecure", false, "Skip TLS certificate verification")
	flag.BoolVar(&opts.insecure, "k", false, "Alias for --insecure")
	flag.StringVar(&opts.caCert, "ca-cert", "", "Path to custom CA certificate PEM file")
	flag.Parse()
	args := flag.Args()
	if len(args) > 0 {
		switch args[0] {
		case "add", "list", "delete", "status", "serve", "userscript", "2fa", "totp", "accounts", "help":
			return opts, args[0], args[1:]
		}
	}
	return opts, "", args
}

func printUsage() {
	fmt.Print(`Usage: codex-autologin [options] [auth_url]
       codex-autologin <command> [args]

Headless OAuth login bridge for OpenAI Codex CLI.

Options:
  -u, --url <url>          Codex / OpenAI OAuth authorize URL
  -e, --email <email>      Account email address
  -p, --password <pass>    Account password
  -t, --totp-secret <sec>  Account TOTP secret or otpauth URI
      --otp <code>         Email OTP code or 2FA code override
  -w, --workspace <ws>     Workspace ID, kind (personal/team), or name
      --session-file <f>   Custom path for sessions.json
      --no-cache           Bypass cached sessions and force fresh login
      --fresh-session      Ignore saved cookies and save the new session
      --code               Print only authorization code to stdout
      --raw                Print raw callback URL to stdout
      --json               Output auth response as structured JSON
      --proxy <url>        HTTP/HTTPS proxy URL
  -k, --insecure           Skip TLS verification
      --ca-cert <file>     Path to custom CA certificate PEM file
  -h, --help               Show this help message

Commands:
  add [flags] [email]      Save an account; can opt in to password or TOTP setup
  list                     List stored accounts
  delete [email]           Remove an account from storage
  status [email]           Check session cookie health, test login, and show usage
  2fa [flags] [email]      Generate a 2FA TOTP code for a stored account (alias: totp)
  serve [flags] [email]    Run loopback server for browser userscript cookie sync
  userscript [--port <p>]  Print the browser userscript for Tampermonkey/Violentmonkey
`)
}

func resolveStore(customPath string) *session.Store {
	if customPath != "" {
		return session.NewStore(customPath)
	}
	defPath, err := session.DefaultPath()
	if err != nil {
		return nil
	}
	return session.NewStore(defPath)
}

func resolveAuthURL(flagVal string, args []string) string {
	if flagVal != "" {
		return flagVal
	}
	if len(args) > 0 && strings.HasPrefix(args[0], "http") {
		return args[0]
	}
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		reader := bufio.NewReader(os.Stdin)
		line, err := reader.ReadString('\n')
		if err == nil || errors.Is(err, io.EOF) {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "http") {
				return trimmed
			}
		}
	}
	return ""
}

func loadEnv() {
	loadEnvFile(".env")
}

func loadEnvFile(path string) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer func() { _ = f.Close() }()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, found := strings.Cut(line, "=")
		if !found {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		if os.Getenv(k) == "" {
			_ = os.Setenv(k, v)
		}
	}
}

func resolveEnvKey(keys ...string) string {
	for _, k := range keys {
		if val := os.Getenv(k); val != "" {
			return val
		}
	}
	return ""
}

func extractLoginHint(authURL string) string {
	if authURL == "" {
		return ""
	}
	u, err := url.Parse(authURL)
	if err != nil {
		return ""
	}
	return u.Query().Get("login_hint")
}

func resolveEmail(flagVal, authURL string, store *session.Store) string {
	if flagVal != "" {
		return flagVal
	}
	if hint := extractLoginHint(authURL); hint != "" {
		return hint
	}
	if envVal := resolveEnvKey("CODEX_LOGIN_EMAIL", "OPENAI_EMAIL", "EMAIL"); envVal != "" {
		return envVal
	}
	if email := resolveStoreEmail(store); email != "" {
		return email
	}
	return promptTerminalInput("Email: ")
}

func resolveStoreEmail(store *session.Store) string {
	if store == nil {
		return ""
	}
	sess, found, err := store.Load("")
	if err == nil && found && sess.Email != "" {
		return sess.Email
	}
	if errors.Is(err, session.ErrMultipleAccounts) {
		return resolveMultipleAccounts(store)
	}
	return ""
}

func resolveMultipleAccounts(store *session.Store) string {
	accounts, err := store.List()
	if err != nil || len(accounts) == 0 {
		return ""
	}
	if chosen := selectAccountTTY(accounts); chosen != "" {
		return chosen
	}
	var emails []string
	for _, a := range accounts {
		emails = append(emails, a.Email)
	}
	fmt.Fprintf(os.Stderr, "error: multiple accounts configured (%s); specify with -e <email>, login_hint in URL, or CODEX_LOGIN_EMAIL\n", strings.Join(emails, ", "))
	os.Exit(1)
	return ""
}

func selectAccountTTY(accounts []session.Session) string {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return ""
	}
	defer func() { _ = tty.Close() }()
	_, _ = fmt.Fprintln(tty, "Multiple accounts configured:")
	for i, a := range accounts {
		_, _ = fmt.Fprintf(tty, "  %d) %s\n", i+1, a.Email)
	}
	_, _ = fmt.Fprintf(tty, "Select account [1-%d]: ", len(accounts))
	scanner := bufio.NewScanner(tty)
	if !scanner.Scan() {
		return ""
	}
	idx := 0
	if _, err := fmt.Sscanf(strings.TrimSpace(scanner.Text()), "%d", &idx); err == nil && idx >= 1 && idx <= len(accounts) {
		return accounts[idx-1].Email
	}
	return ""
}

func promptTerminalInput(prompt string) string {
	value, _ := readTerminalInput(prompt)
	return value
}

func readTerminalInput(prompt string) (string, bool) {
	if term.IsTerminal(int(os.Stdin.Fd())) {
		return scanPrompt(os.Stdin, os.Stderr, prompt)
	}
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return scanPrompt(os.Stdin, os.Stderr, prompt)
	}
	defer func() { _ = tty.Close() }()
	return scanPrompt(tty, tty, prompt)
}

func scanPrompt(input io.Reader, output io.Writer, prompt string) (string, bool) {
	_, _ = fmt.Fprint(output, prompt)
	scanner := bufio.NewScanner(input)
	if scanner.Scan() {
		return strings.TrimSpace(scanner.Text()), true
	}
	return "", false
}

func promptTerminalPassword(prompt string) string {
	if term.IsTerminal(int(os.Stdin.Fd())) {
		return promptPassword(prompt)
	}
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return ""
	}
	defer func() { _ = tty.Close() }()
	_, _ = fmt.Fprint(tty, prompt)
	bytePass, err := term.ReadPassword(int(tty.Fd()))
	_, _ = fmt.Fprintln(tty)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(bytePass))
}

func resolvePassword(flagVal, email string, store *session.Store) string {
	if flagVal != "" {
		return flagVal
	}
	if val := resolveEnvKey("CODEX_LOGIN_PASSWORD", "OPENAI_PASSWORD", "PASSWORD"); val != "" {
		return val
	}
	if store != nil && email != "" {
		sess, found, err := store.Load(email)
		if err == nil && found && sess.Password != "" {
			return sess.Password
		}
	}
	return ""
}

func resolveTOTP(flagVal, email string, store *session.Store) string {
	if flagVal != "" {
		return flagVal
	}
	if val := resolveEnvKey("CODEX_LOGIN_TOTP", "OPENAI_TOTP", "2FA_SECRET", "TOTP_SECRET", "TOTP"); val != "" {
		return val
	}
	if store != nil && email != "" {
		sess, found, err := store.Load(email)
		if err == nil && found && sess.TOTPSecret != "" {
			return sess.TOTPSecret
		}
	}
	return ""
}

func resolveOTP(flagVal string) string {
	if flagVal != "" {
		return flagVal
	}
	return resolveEnvKey("CODEX_LOGIN_OTP", "OTP")
}

func resolveWorkspace(flagVal string) string {
	if flagVal != "" {
		return flagVal
	}
	return resolveEnvKey("CODEX_WORKSPACE", "OPENAI_WORKSPACE")
}

func notifyLocalListener(callbackURL string) {
	u, err := url.Parse(callbackURL)
	if err != nil {
		return
	}
	h := u.Hostname()
	if h != "localhost" && h != "127.0.0.1" {
		return
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, callbackURL, nil)
	if err != nil {
		return
	}
	client := &http.Client{
		Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err == nil {
		_ = resp.Body.Close()
	}
}

func outputResult(res *bridge.AuthResult, opts cliOptions) {
	if opts.jsonOutput {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
		return
	}
	if opts.codeOnly {
		fmt.Println(res.Code)
		return
	}
	if opts.rawOutput {
		fmt.Println(res.CallbackURL)
		return
	}
	if res.Email != "" {
		fmt.Fprintf(os.Stderr, "Logged in as %s\n", res.Email)
	}
	fmt.Println(res.CallbackURL)
}
