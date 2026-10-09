package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"net/url"
	"os"
)

type transportConfig struct {
	proxy    string
	insecure bool
	caCert   string
}

func resolveTransportConfig(opts cliOptions) transportConfig {
	cfg := transportConfig{
		proxy:    opts.proxy,
		insecure: opts.insecure,
		caCert:   opts.caCert,
	}
	applyEnvOverrides(&cfg)
	return cfg
}

func applyEnvOverrides(cfg *transportConfig) {
	if cfg.proxy == "" {
		cfg.proxy = firstNonEmptyEnv("CODEX_PROXY", "HTTPS_PROXY", "HTTP_PROXY")
	}
	if !cfg.insecure && isEnvTrue("CODEX_INSECURE") {
		cfg.insecure = true
	}
	if cfg.caCert == "" {
		cfg.caCert = os.Getenv("CODEX_CA_CERT")
	}
}

func buildTransport(cfg transportConfig) (*http.Transport, error) {
	tlsCfg, err := buildTLSConfig(cfg)
	if err != nil {
		return nil, err
	}
	base, ok := http.DefaultTransport.(*http.Transport)
	var tr *http.Transport
	if ok {
		tr = base.Clone()
	} else {
		tr = &http.Transport{}
	}
	tr.TLSClientConfig = tlsCfg
	if cfg.proxy != "" {
		proxyURL, err := url.Parse(cfg.proxy)
		if err != nil {
			return nil, fmt.Errorf("invalid proxy URL %q: %w", cfg.proxy, err)
		}
		tr.Proxy = http.ProxyURL(proxyURL)
	}
	return tr, nil
}

func buildTLSConfig(cfg transportConfig) (*tls.Config, error) {
	tlsCfg := &tls.Config{
		InsecureSkipVerify: cfg.insecure, //nolint:gosec // user requested TLS bypass for debugging/proxy
	}
	if cfg.caCert != "" {
		if err := appendCertFromFile(tlsCfg, cfg.caCert); err != nil {
			return nil, err
		}
		return tlsCfg, nil
	}
	return tlsCfg, nil
}

func appendCertFromFile(tlsCfg *tls.Config, path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read CA certificate %q: %w", path, err)
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(data) {
		return fmt.Errorf("failed to parse PEM certificate from %q", path)
	}
	tlsCfg.RootCAs = pool
	return nil
}

func firstNonEmptyEnv(keys ...string) string {
	for _, k := range keys {
		if v := os.Getenv(k); v != "" {
			return v
		}
	}
	return ""
}

func isEnvTrue(key string) bool {
	v := os.Getenv(key)
	return v == "1" || v == "true" || v == "TRUE"
}
