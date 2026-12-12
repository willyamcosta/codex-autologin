package main

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

func startTwoFactorTestProxy(t *testing.T, handler http.Handler) string {
	t.Helper()
	upstream := httptest.NewTLSServer(handler)
	t.Cleanup(upstream.Close)
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		forwardTwoFactorTestTunnel(w, r, upstream.Listener.Addr().String())
	}))
	t.Cleanup(proxy.Close)
	return proxy.URL
}

func forwardTwoFactorTestTunnel(w http.ResponseWriter, r *http.Request, upstream string) {
	if r.Method != http.MethodConnect {
		http.Error(w, "CONNECT required", http.StatusMethodNotAllowed)
		return
	}
	destination, err := net.Dial("tcp", upstream)
	if err != nil {
		http.Error(w, "test server unavailable", http.StatusBadGateway)
		return
	}
	defer func() { _ = destination.Close() }()
	client, _, err := w.(http.Hijacker).Hijack()
	if err != nil {
		return
	}
	defer func() { _ = client.Close() }()
	_, _ = client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
	go func() { _, _ = io.Copy(destination, client) }()
	_, _ = io.Copy(client, destination)
}
