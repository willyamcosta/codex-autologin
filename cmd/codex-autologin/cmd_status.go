package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"codex-autologin/internal/auth"
	"codex-autologin/internal/bridge"
	"codex-autologin/internal/sentinel"
	"codex-autologin/internal/session"
)

func handleStatus(args []string, store *session.Store, opts cliOptions) {
	if store == nil {
		fmt.Fprintln(os.Stderr, "error: session store unavailable")
		os.Exit(1)
	}
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	jsonFlag := fs.Bool("json", false, "Output status as structured JSON")
	emailFlag := fs.String("email", "", "Account email")
	fs.StringVar(emailFlag, "e", "", "Alias for --email")
	_ = fs.Parse(args)
	if *jsonFlag {
		opts.jsonOutput = true
	}
	if *emailFlag != "" {
		opts.email = *emailFlag
	}
	targetEmail := resolveStatusTarget(fs.Args(), opts)
	if targetEmail != "" {
		if !checkSingleAccountStatus(targetEmail, store, opts) {
			os.Exit(1)
		}
		return
	}
	accounts, err := store.List()
	if err != nil || len(accounts) == 0 {
		fmt.Fprintln(os.Stderr, "No stored accounts.")
		return
	}
	allHealthy := true
	for i, a := range accounts {
		if i > 0 {
			fmt.Println()
		}
		if !checkSingleAccountStatus(a.Email, store, opts) {
			allHealthy = false
		}
	}
	if !allHealthy {
		os.Exit(1)
	}
}

func resolveStatusTarget(args []string, opts cliOptions) string {
	if len(args) > 0 && strings.TrimSpace(args[0]) != "" {
		return strings.TrimSpace(args[0])
	}
	return strings.TrimSpace(opts.email)
}

func checkSingleAccountStatus(email string, store *session.Store, opts cliOptions) bool {
	sess, found, err := store.Load(email)
	if err != nil || !found {
		fmt.Fprintf(os.Stderr, "error: account %q not found in store\n", email)
		return false
	}
	client := buildStatusClient(opts)
	health, err := storedAccountHealth(context.Background(), store, sess, client)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return false
	}
	printHealthyStatus(email, health, opts.jsonOutput)
	return health.Active
}

func storedAccountHealth(ctx context.Context, store *session.Store, sess session.Session, client *auth.Client) (auth.SessionHealth, error) {
	var health auth.SessionHealth
	check := func(ctx context.Context, cookies string) (auth.SessionHealth, error) {
		var err error
		health, err = client.CheckSessionHealth(ctx, cookies)
		return health, err
	}
	login := func(account session.Session) (session.Session, error) {
		fmt.Fprintf(os.Stderr, "Account %s session is inactive. Signing in again...\n", account.Email)
		creds := auth.Credentials{Email: account.Email, Password: account.Password, TOTPSecret: account.TOTPSecret}
		return runInteractiveLogin(client, creds).session, nil
	}
	err := ensureAccountSession(ctx, store, sess, check, login)
	return health, err
}

func buildStatusClient(opts cliOptions) *auth.Client {
	tCfg := resolveTransportConfig(opts)
	transport, err := buildTransport(tCfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	env := sentinel.DefaultEnvironment("https://auth.openai.com", bridge.DefaultUserAgent)
	return auth.NewClientWithTransport(transport, env)
}

func printHealthyStatus(email string, h auth.SessionHealth, asJSON bool) {
	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(h)
		return
	}
	if !h.Active {
		fmt.Printf("Account: %s\nStatus:  Inactive\n", email)
		return
	}
	fmt.Printf("Account: %s\n", email)
	fmt.Println("Status:  Active (cookies healthy)")
	if h.PlanType != "" {
		fmt.Printf("Plan:    %s\n", h.PlanType)
	}
	if h.Usage != nil {
		printUsageStats(h.Usage)
		return
	}
	if h.CodexUsage != "" {
		fmt.Printf("Usage:   %s\n", h.CodexUsage)
	}
}

func printUsageStats(u *auth.UsageStats) {
	rl := u.RateLimit
	if rl.PrimaryWindow != nil || rl.SecondaryWindow != nil {
		fmt.Println("Limits:")
		printWindowIfPresent(rl.PrimaryWindow)
		printWindowIfPresent(rl.SecondaryWindow)
	}
	if u.Credits.HasCredits && u.Credits.Balance != "" {
		fmt.Printf("Credits: %s\n", u.Credits.Balance)
		return
	}
	fmt.Println("Credits: none")
}

func printWindowIfPresent(w *auth.RateLimitWindow) {
	if w == nil {
		return
	}
	label := formatWindowLabel(w.LimitWindowSeconds)
	reset := formatRemainingDuration(w.ResetAfterSeconds)
	fmt.Printf("  • %-7s %2d%% used (resets in %s)\n", label, w.UsedPercent, reset)
}

func formatWindowLabel(secs int64) string {
	switch secs {
	case 18000:
		return "5-hour:"
	case 604800:
		return "Weekly:"
	default:
		if secs%86400 == 0 {
			return fmt.Sprintf("%d-day:", secs/86400)
		}
		if secs%3600 == 0 {
			return fmt.Sprintf("%d-hour:", secs/3600)
		}
		return fmt.Sprintf("%ds:", secs)
	}
}

func formatRemainingDuration(secs int64) string {
	if secs <= 0 {
		return "now"
	}
	days := secs / 86400
	hours := (secs % 86400) / 3600
	mins := (secs % 3600) / 60
	if days > 0 {
		return fmt.Sprintf("%dd %dh", days, hours)
	}
	if hours > 0 {
		return fmt.Sprintf("%dh %dm", hours, mins)
	}
	return fmt.Sprintf("%dm", mins)
}
