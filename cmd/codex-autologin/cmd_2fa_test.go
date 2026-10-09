package main

import (
	"path/filepath"
	"testing"
	"time"

	"codex-autologin/internal/auth"
	"codex-autologin/internal/session"
)

func TestBuild2FAOutputFromStore(t *testing.T) {
	store := session.NewStore(filepath.Join(t.TempDir(), "sessions.json"))
	const secret = "JBSWY3DPEHPK3PXP"
	if err := store.SaveAccount("user@example.test", "pw", secret); err != nil {
		t.Fatalf("SaveAccount error: %v", err)
	}
	now := time.Unix(1700000010, 0).UTC()
	cfg, err := auth.ParseTOTP(secret)
	if err != nil {
		t.Fatalf("ParseTOTP error: %v", err)
	}
	wantCode := cfg.CodeAt(now)

	out, err := build2FAOutput("user@example.test", "", store, now)
	if err != nil {
		t.Fatalf("build2FAOutput error: %v", err)
	}
	if out.Code != wantCode {
		t.Errorf("Code = %q, want %q", out.Code, wantCode)
	}
	if out.Period != 30 {
		t.Errorf("Period = %d, want 30", out.Period)
	}
	if out.RemainingSeconds != 30 {
		t.Errorf("RemainingSeconds = %d, want 30", out.RemainingSeconds)
	}
}

func TestBuild2FAOutputMissingSecret(t *testing.T) {
	store := session.NewStore(filepath.Join(t.TempDir(), "sessions.json"))
	if err := store.SaveAccount("nosecret@example.test", "pw", ""); err != nil {
		t.Fatalf("SaveAccount error: %v", err)
	}
	if _, err := build2FAOutput("nosecret@example.test", "", store, time.Now()); err == nil {
		t.Fatal("expected error when TOTP secret is missing")
	}
}

func TestBuild2FAOutputExplicitSecret(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	out, err := build2FAOutput("", "JBSWY3DPEHPK3PXP", nil, now)
	if err != nil {
		t.Fatalf("build2FAOutput error: %v", err)
	}
	if len(out.Code) != 6 {
		t.Errorf("expected 6-digit code, got %q", out.Code)
	}
	if out.RemainingSeconds != 10 {
		t.Errorf("RemainingSeconds = %d, want 10", out.RemainingSeconds)
	}
}
