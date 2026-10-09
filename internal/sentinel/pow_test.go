package sentinel

import (
	"strings"
	"testing"
)

func testEnvironment() Environment {
	tick := 0.0
	return Environment{
		BaseURL:             "https://chatgpt.com",
		UserAgent:           "test-agent",
		Language:            "en-US",
		Platform:            "linux",
		ScreenWidth:         1920,
		ScreenHeight:        1080,
		HardwareConcurrency: 8,
		SessionID:           "00000000-0000-4000-a000-000000000000",
		TimeOrigin:          1000,
		Rand:                func() float64 { return 0.5 },
		DateString:          func() string { return "Mon Jan 01 2026 00:00:00 GMT+0000" },
		Now: func() float64 {
			tick++
			return tick
		},
	}
}

func TestProofHashMatchesReferenceVectors(t *testing.T) {
	vectors := map[string]string{
		"":                    "ab3e7c0b",
		"a":                   "1a80b1b3",
		"hello":               "888d766e",
		"gAAAAAB":             "4a280c64",
		"seed123~S":           "7b1d0740",
		"The quick brown fox": "23abb1d5",
		"0123456789abcdef":    "a439268b",
	}
	for input, want := range vectors {
		if got := proofHash(input); got != want {
			t.Errorf("proofHash(%q) = %s, want %s", input, got, want)
		}
	}
}

func TestSolveProofOfWorkProducesAcceptableToken(t *testing.T) {
	env := testEnvironment()
	challenge := ProofChallenge{Seed: "backend-seed-xyz", Difficulty: "0"}

	token := env.SolveProofOfWork(challenge)
	if !strings.HasPrefix(token, enforcementPrefix) {
		t.Fatalf("token %q lacks enforcement prefix", token)
	}
	answer := strings.TrimPrefix(token, enforcementPrefix)
	if !strings.HasSuffix(answer, "~S") {
		t.Fatalf("solved answer %q lacks ~S suffix", answer)
	}
	base64Answer := strings.TrimSuffix(answer, "~S")
	if !meetsDifficulty(proofHash(challenge.Seed+base64Answer), challenge.Difficulty) {
		t.Errorf("produced answer does not satisfy difficulty %q", challenge.Difficulty)
	}
}

func TestSolveExhaustsToFailureToken(t *testing.T) {
	env := testEnvironment()
	env.MaxAttempts = 3
	result := env.solveProofOfWork(ProofChallenge{Seed: "s", Difficulty: "00000000"})
	if !strings.Contains(result.Token, failurePrefix) {
		t.Errorf("exhausted solve did not yield failure token: %q", result.Token)
	}
	if result.Solved || result.Attempts != 3 {
		t.Errorf("exhausted solve report = %#v", result)
	}
}

func TestProofSolveReportsSuccessfulAttempt(t *testing.T) {
	result := testEnvironment().solveProofOfWork(ProofChallenge{Seed: "s", Difficulty: "f"})
	if !result.Solved || result.Attempts != 1 {
		t.Errorf("successful solve report = %#v", result)
	}
}

func TestRequirementsTokenPrefix(t *testing.T) {
	token := testEnvironment().RequirementsToken()
	if !strings.HasPrefix(token, requirementsPrefix) {
		t.Errorf("requirements token %q lacks prefix %q", token, requirementsPrefix)
	}
}
