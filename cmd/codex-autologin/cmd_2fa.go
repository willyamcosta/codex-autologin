package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"codex-autologin/internal/auth"
	"codex-autologin/internal/session"
)

type totpOutput struct {
	Email            string `json:"email,omitempty"`
	Code             string `json:"code"`
	RemainingSeconds int    `json:"remaining_seconds"`
	Period           int    `json:"period"`
}

func handle2FA(args []string, store *session.Store, opts cliOptions) {
	fs := flag.NewFlagSet("2fa", flag.ExitOnError)
	emailFlag := fs.String("email", opts.email, "Account email")
	fs.StringVar(emailFlag, "e", opts.email, "Alias for --email")
	totpFlag := fs.String("totp-secret", opts.totpSecret, "TOTP secret or otpauth URI")
	fs.StringVar(totpFlag, "t", opts.totpSecret, "Alias for --totp-secret")
	jsonFlag := fs.Bool("json", opts.jsonOutput, "Output code as JSON")
	_ = fs.Parse(reorderFlagArgs(args))

	targetEmail := resolve2FAEmail(fs.Args(), *emailFlag, *totpFlag, store)
	out, err := build2FAOutput(targetEmail, *totpFlag, store, time.Now())
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	print2FAOutput(out, *jsonFlag)
}

func resolve2FAEmail(args []string, flagEmail, flagSecret string, store *session.Store) string {
	if len(args) > 0 && strings.TrimSpace(args[0]) != "" {
		return strings.TrimSpace(args[0])
	}
	if strings.TrimSpace(flagEmail) != "" {
		return strings.TrimSpace(flagEmail)
	}
	if envVal := resolveEnvKey("CODEX_LOGIN_EMAIL", "OPENAI_EMAIL", "EMAIL"); envVal != "" {
		return envVal
	}
	if strings.TrimSpace(flagSecret) != "" {
		return ""
	}
	return resolveStoreEmail(store)
}

func build2FAOutput(email, flagSecret string, store *session.Store, now time.Time) (totpOutput, error) {
	secret := resolveTOTP(flagSecret, email, store)
	if strings.TrimSpace(secret) == "" {
		if email != "" {
			return totpOutput{}, fmt.Errorf("no TOTP secret found for %s", email)
		}
		return totpOutput{}, fmt.Errorf("no TOTP secret provided or stored")
	}
	cfg, err := auth.ParseTOTP(secret)
	if err != nil || cfg == nil {
		return totpOutput{}, fmt.Errorf("invalid TOTP secret: %w", err)
	}
	return totpOutput{
		Email:            email,
		Code:             cfg.CodeAt(now),
		RemainingSeconds: cfg.RemainingSeconds(now),
		Period:           cfg.Period(),
	}, nil
}

func print2FAOutput(out totpOutput, asJSON bool) {
	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(out)
		return
	}
	fmt.Println(out.Code)
	if out.Email != "" {
		fmt.Fprintf(os.Stderr, "%s (valid for %ds)\n", out.Email, out.RemainingSeconds)
		return
	}
	fmt.Fprintf(os.Stderr, "valid for %ds\n", out.RemainingSeconds)
}

func reorderFlagArgs(args []string) []string {
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !strings.HasPrefix(a, "-") || a == "-" {
			pos = append(pos, a)
			continue
		}
		flags = append(flags, a)
		if !strings.Contains(a, "=") && a != "--json" && a != "-json" && i+1 < len(args) {
			i++
			flags = append(flags, args[i])
		}
	}
	return append(flags, pos...)
}
