package sentinel

import (
	"crypto/rand"
	"math/big"
	mathrand "math/rand"
	"strconv"
	"time"

	"github.com/google/uuid"
)

type Environment struct {
	BaseURL             string
	UserAgent           string
	Language            string
	Platform            string
	ScreenWidth         int
	ScreenHeight        int
	HardwareConcurrency int
	MaxAttempts         int
	SessionID           string
	TimeOrigin          float64
	Now                 func() float64
	Rand                func() float64
	DateString          func() string
}

func DefaultEnvironment(baseURL, userAgent string) Environment {
	origin := time.Now()
	return Environment{
		BaseURL:             baseURL,
		UserAgent:           userAgent,
		Language:            "en-US",
		Platform:            "linux",
		ScreenWidth:         1920,
		ScreenHeight:        1080,
		HardwareConcurrency: 8,
		MaxAttempts:         defaultMaxAttempts,
		SessionID:           randomUUID(),
		TimeOrigin:          float64(origin.UnixMilli()),
		Now:                 func() float64 { return float64(time.Since(origin).Milliseconds()) },
		Rand:                mathrand.Float64,
		DateString:          func() string { return time.Now().Format("Mon Jan 02 2006 15:04:05 GMT-0700") },
	}
}

func (e Environment) buildConfig() []any {
	scriptSources := []string{
		e.BaseURL + "/_next/static/chunks/main.js",
		e.BaseURL + "/_next/static/chunks/app.js",
	}
	documentKeys := []string{"body", "documentElement", "cookie", "location"}
	windowKeys := []string{"document", "navigator", "location", "fetch", "crypto"}

	return []any{
		e.ScreenWidth + e.ScreenHeight,
		e.DateString(),
		nil,
		0,
		e.UserAgent,
		e.pick(scriptSources),
		"codex-autologin",
		e.Language,
		e.Language,
		0,
		e.navigatorProbe(),
		e.pick(documentKeys),
		e.pick(windowKeys),
		e.Now(),
		e.SessionID,
		"",
		e.HardwareConcurrency,
		e.TimeOrigin,
		0, 0, 0, 0, 0, 0, 0,
	}
}

func (e Environment) navigatorProbe() string {
	key := e.pick([]string{"userAgent", "language", "hardwareConcurrency", "platform"})
	if key == "" {
		return ""
	}
	return key + "−" + e.prototypeValue(key)
}

func (e Environment) prototypeValue(key string) string {
	switch key {
	case "userAgent":
		return e.UserAgent
	case "language":
		return e.Language
	case "hardwareConcurrency":
		return strconv.Itoa(e.HardwareConcurrency)
	case "platform":
		return e.Platform
	default:
		return "undefined"
	}
}

func (e Environment) pick(items []string) string {
	if len(items) == 0 {
		return ""
	}
	index := int(e.Rand() * float64(len(items)))
	if index >= len(items) {
		index = len(items) - 1
	}
	return items[index]
}

func randomUUID() string {
	value, err := uuid.NewRandom()
	if err != nil {
		return strconv.FormatInt(int64(bigRand()), 16)
	}
	return value.String()
}

func bigRand() int64 {
	n, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		return time.Now().UnixNano()
	}
	return n.Int64()
}
