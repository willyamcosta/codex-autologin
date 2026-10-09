package auth

import (
	"crypto/sha256"
	"hash"
	"testing"
	"time"
)

func TestCodeAtMatchesRFC6238(t *testing.T) {
	sha1Cfg := mustConfig(t, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 8, nil)
	sha256Cfg := mustConfig(t, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA", 8, sha256.New)
	cases := []struct {
		name    string
		cfg     totpConfig
		seconds int64
		want    string
	}{
		{"sha1 t59", sha1Cfg, 59, "94287082"},
		{"sha1 t1111111109", sha1Cfg, 1111111109, "07081804"},
		{"sha1 t1234567890", sha1Cfg, 1234567890, "89005924"},
		{"sha1 t20000000000", sha1Cfg, 20000000000, "65353130"},
		{"sha256 t59", sha256Cfg, 59, "46119246"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := tc.cfg.CodeAt(time.Unix(tc.seconds, 0))
			if got != tc.want {
				t.Errorf("CodeAt(%d) = %q, want %q", tc.seconds, got, tc.want)
			}
		})
	}
}

func TestParseOTPAuthURI(t *testing.T) {
	cfg, err := parseOTPAuthURI("otpauth://totp/ChatGPT:user@example.test?secret=jbsw y3dp ehpk 3pxp&issuer=ChatGPT")
	if err != nil {
		t.Fatalf("parseOTPAuthURI: %v", err)
	}
	if cfg.digits != 6 || cfg.period != 30 {
		t.Errorf("defaults: digits=%d period=%d, want 6/30", cfg.digits, cfg.period)
	}
	clean, err := parseOTPAuthURI("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP")
	if err != nil {
		t.Fatalf("parseOTPAuthURI clean: %v", err)
	}
	if got, want := cfg.CodeAt(time.Unix(59, 0)), clean.CodeAt(time.Unix(59, 0)); got != want {
		t.Errorf("spaced secret code %q != clean %q", got, want)
	}
}

func mustConfig(t *testing.T, secret string, digits int, newHash func() hash.Hash) totpConfig {
	t.Helper()
	raw, err := decodeBase32Secret(secret)
	if err != nil {
		t.Fatalf("decodeBase32Secret(%q): %v", secret, err)
	}
	if newHash == nil {
		var err error
		newHash, err = hashForAlgorithm("")
		if err != nil {
			t.Fatalf("hashForAlgorithm: %v", err)
		}
	}
	return totpConfig{secret: raw, digits: digits, period: 30, newHash: newHash}
}
