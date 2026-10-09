package main

import (
	"crypto/tls"
	"testing"
)

func TestResolveTransportConfigDefault(t *testing.T) {
	t.Setenv("CODEX_PROXY", "")
	t.Setenv("HTTPS_PROXY", "")
	t.Setenv("HTTP_PROXY", "")
	t.Setenv("CODEX_INSECURE", "")
	t.Setenv("CODEX_CA_CERT", "")

	opts := cliOptions{}
	cfg := resolveTransportConfig(opts)
	if cfg.proxy != "" || cfg.insecure || cfg.caCert != "" {
		t.Fatalf("expected empty config, got %+v", cfg)
	}
}

func TestResolveTransportConfigEnvOverrides(t *testing.T) {
	t.Setenv("CODEX_PROXY", "http://127.0.0.1:9090")
	t.Setenv("CODEX_INSECURE", "1")
	t.Setenv("CODEX_CA_CERT", "/path/to/custom-ca.pem")

	cfg := resolveTransportConfig(cliOptions{})
	if cfg.proxy != "http://127.0.0.1:9090" {
		t.Fatalf("expected proxy from env, got %s", cfg.proxy)
	}
	if !cfg.insecure {
		t.Fatalf("expected insecure from env")
	}
	if cfg.caCert != "/path/to/custom-ca.pem" {
		t.Fatalf("expected caCert from env, got %s", cfg.caCert)
	}
}

func TestBuildTransportWithProxy(t *testing.T) {
	cfg := transportConfig{
		proxy:    "http://127.0.0.1:9090",
		insecure: true,
	}
	tr, err := buildTransport(cfg)
	if err != nil {
		t.Fatalf("buildTransport error: %v", err)
	}
	if tr.TLSClientConfig == nil || !tr.TLSClientConfig.InsecureSkipVerify {
		t.Fatalf("expected InsecureSkipVerify=true")
	}
}

func TestBuildTLSConfigInsecure(t *testing.T) {
	cfg := transportConfig{insecure: true}
	tlsCfg, err := buildTLSConfig(cfg)
	if err != nil {
		t.Fatalf("buildTLSConfig error: %v", err)
	}
	if !tlsCfg.InsecureSkipVerify {
		t.Fatalf("expected InsecureSkipVerify true")
	}
}

func TestBuildTLSConfigCustomMissingCA(t *testing.T) {
	cfg := transportConfig{caCert: "/nonexistent/cert.pem"}
	_, err := buildTLSConfig(cfg)
	if err == nil {
		t.Fatalf("expected error for non-existent CA cert")
	}
}

func TestAppendCertFromFileInvalidPEM(t *testing.T) {
	tmp := t.TempDir() + "/bad.pem"
	tlsCfg := &tls.Config{}
	err := appendCertFromFile(tlsCfg, tmp)
	if err == nil {
		t.Fatalf("expected error reading missing file")
	}
}
