package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"codex-autologin/internal/bridge"
	"codex-autologin/internal/session"
)

func TestScanPromptDistinguishesBlankInputFromEOF(t *testing.T) {
	var output bytes.Buffer
	blank, blankOK := scanPrompt(strings.NewReader("\n"), &output, "Code: ")
	ended, endedOK := scanPrompt(strings.NewReader(""), &output, "Code: ")
	if blank != "" || !blankOK || ended != "" || endedOK {
		t.Fatalf("blank = %q, %v; EOF = %q, %v", blank, blankOK, ended, endedOK)
	}
}

func TestResolveAuthURL(t *testing.T) {
	url1 := resolveAuthURL("https://auth.openai.com/oauth/authorize?test=1", nil)
	if url1 != "https://auth.openai.com/oauth/authorize?test=1" {
		t.Errorf("expected flag url, got %s", url1)
	}

	url2 := resolveAuthURL("", []string{"https://auth.openai.com/oauth/authorize?test=2"})
	if url2 != "https://auth.openai.com/oauth/authorize?test=2" {
		t.Errorf("expected positional url, got %s", url2)
	}

	url3 := resolveAuthURL("", []string{"accounts", "list"})
	if url3 != "" {
		t.Errorf("expected empty url for subcommand, got %s", url3)
	}
}

func TestResolveStore(t *testing.T) {
	tempDir := t.TempDir()
	customPath := filepath.Join(tempDir, "custom.json")
	store := resolveStore(customPath)
	if store == nil {
		t.Fatal("expected non-nil store")
	}

	defStore := resolveStore("")
	if defStore == nil {
		t.Fatal("expected non-nil default store")
	}
}

func TestOutputResultPlain(t *testing.T) {
	res := &bridge.AuthResult{
		CallbackURL: "http://localhost:1455/auth/callback?code=abc&state=xyz",
		Code:        "abc",
		State:       "xyz",
	}
	outputResult(res, cliOptions{})
	outputResult(res, cliOptions{jsonOutput: true})
	outputResult(res, cliOptions{rawOutput: true})
	outputResult(res, cliOptions{codeOnly: true})
}

func TestResolveEmail(t *testing.T) {
	tempDir := t.TempDir()
	store := session.NewStore(filepath.Join(tempDir, "sessions.json"))
	if err := store.SaveAccount("store@example.test", "p", "t"); err != nil {
		t.Fatalf("SaveAccount error: %v", err)
	}

	// 1. Flag takes highest priority
	if got := resolveEmail("flag@example.test", "https://auth.openai.com?login_hint=hint@example.test", store); got != "flag@example.test" {
		t.Errorf("flag priority = %s, want flag@example.test", got)
	}

	// 2. URL login_hint takes second priority
	if got := resolveEmail("", "https://auth.openai.com?login_hint=hint@example.test", store); got != "hint@example.test" {
		t.Errorf("hint priority = %s, want hint@example.test", got)
	}

	// 3. Single store account takes priority when no flag or hint
	if got := resolveEmail("", "https://auth.openai.com", store); got != "store@example.test" {
		t.Errorf("store priority = %s, want store@example.test", got)
	}

	// 4. Multiple store accounts with flag resolves flag email
	if err := store.SaveAccount("second@example.test", "p2", "t2"); err != nil {
		t.Fatalf("SaveAccount error: %v", err)
	}
	if got := resolveEmail("second@example.test", "https://auth.openai.com", store); got != "second@example.test" {
		t.Errorf("multi-account with flag = %s, want second@example.test", got)
	}

	// 5. Multiple store accounts with login_hint resolves hinted email
	if got := resolveEmail("", "https://auth.openai.com?login_hint=second@example.test", store); got != "second@example.test" {
		t.Errorf("multi-account with hint = %s, want second@example.test", got)
	}
}
