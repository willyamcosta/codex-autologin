package auth

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"hash"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type totpConfig struct {
	secret  []byte
	digits  int
	period  int
	newHash func() hash.Hash
}

func ParseTOTP(raw string) (*totpConfig, error) {
	return parseTOTP(raw)
}

func parseTOTP(raw string) (*totpConfig, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	if strings.HasPrefix(trimmed, "otpauth://") {
		return parseOTPAuthURI(trimmed)
	}
	cfg, err := totpConfigFromValues(url.Values{"secret": {trimmed}})
	if err != nil {
		return nil, err
	}
	return &cfg, nil
}

func parseOTPAuthURI(raw string) (*totpConfig, error) {
	parsed, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid otpauth URI")
	}
	if parsed.Scheme != "otpauth" || parsed.Host != "totp" {
		return nil, fmt.Errorf("expected otpauth://totp/ URI")
	}
	cfg, err := totpConfigFromValues(parsed.Query())
	if err != nil {
		return nil, err
	}
	return &cfg, nil
}

func totpConfigFromValues(query url.Values) (totpConfig, error) {
	secret, err := decodeBase32Secret(query.Get("secret"))
	if err != nil {
		return totpConfig{}, err
	}
	digits, err := intParam(query.Get("digits"), 6)
	if err != nil {
		return totpConfig{}, err
	}
	if digits < 6 || digits > 8 {
		return totpConfig{}, fmt.Errorf("TOTP digits must be between 6 and 8")
	}
	period, err := intParam(query.Get("period"), 30)
	if err != nil {
		return totpConfig{}, err
	}
	newHash, err := hashForAlgorithm(query.Get("algorithm"))
	if err != nil {
		return totpConfig{}, err
	}
	return totpConfig{secret: secret, digits: digits, period: period, newHash: newHash}, nil
}

func decodeBase32Secret(raw string) ([]byte, error) {
	cleaned := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(raw), " ", ""))
	if cleaned == "" {
		return nil, fmt.Errorf("empty base32 secret")
	}
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.TrimRight(cleaned, "="))
	if err != nil {
		return nil, fmt.Errorf("decode base32 secret: %w", err)
	}
	return secret, nil
}

func hashForAlgorithm(name string) (func() hash.Hash, error) {
	switch strings.ToUpper(strings.TrimSpace(name)) {
	case "", "SHA1":
		return sha1.New, nil
	case "SHA256":
		return sha256.New, nil
	case "SHA512":
		return sha512.New, nil
	default:
		return nil, fmt.Errorf("unsupported algorithm: %q", name)
	}
}

func intParam(raw string, fallback int) (int, error) {
	if strings.TrimSpace(raw) == "" {
		return fallback, nil
	}
	val, err := strconv.Atoi(raw)
	if err != nil || val <= 0 {
		return 0, fmt.Errorf("expected positive integer: %q", raw)
	}
	return val, nil
}

func (c *totpConfig) CodeAt(at time.Time) string {
	counter := uint64(at.Unix()) / uint64(c.period)
	return hotp(c.secret, counter, c.digits, c.newHash)
}

func (c *totpConfig) Period() int {
	return c.period
}

func (c *totpConfig) RemainingSeconds(at time.Time) int {
	rem := c.period - int(at.Unix()%int64(c.period))
	if rem == 0 {
		return c.period
	}
	return rem
}

func hotp(secret []byte, counter uint64, digits int, newHash func() hash.Hash) string {
	var message [8]byte
	binary.BigEndian.PutUint64(message[:], counter)
	mac := hmac.New(newHash, secret)
	mac.Write(message[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	truncated := binary.BigEndian.Uint32(sum[offset:offset+4]) & 0x7fffffff
	return fmt.Sprintf("%0*d", digits, truncated%pow10(digits))
}

func pow10(n int) uint32 {
	res := uint32(1)
	for range n {
		res *= 10
	}
	return res
}
