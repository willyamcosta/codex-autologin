package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"codex-autologin/internal/session"
)

func TestEnrollmentDoesNotClaimFailedSaveSucceeded(t *testing.T) {
	dir := t.TempDir()
	parent := filepath.Join(dir, "parent")
	if err := os.WriteFile(parent, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	file, err := os.Create(filepath.Join(dir, "stderr"))
	if err != nil {
		t.Fatal(err)
	}
	original := os.Stderr
	os.Stderr = file
	defer func() { os.Stderr = original }()
	saveErr := saveEnrolledFactor(session.NewStore(filepath.Join(parent, "sessions.json")), session.Session{Email: "user@example.test"}, "token", "secret", []string{"test-recovery"})
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(file.Name())
	if err != nil {
		t.Fatal(err)
	}
	output := string(raw)
	if saveErr == nil || !strings.Contains(saveErr.Error(), "could not save") || strings.Contains(output, "Secret saved") || !strings.Contains(output, "test-recovery") {
		t.Fatal("failed enrollment save was not reported or recovery codes were lost")
	}
}
