package main

import (
	"errors"
	"net"
	"net/http"
	"strconv"
	"time"
)

func serveAddress(bind string, port int) (string, error) {
	if !loopbackHostname(bind) {
		return "", errors.New("cookie sync must bind to a loopback address")
	}
	if port < 1 || port > 65535 {
		return "", errors.New("port must be between 1 and 65535")
	}
	return net.JoinHostPort(bind, strconv.Itoa(port)), nil
}

func loopbackHostname(host string) bool {
	return host == "localhost" || net.ParseIP(host).IsLoopback()
}

func restrictServeAccess(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(r.Host)
		if err != nil {
			host = r.Host
		}
		if !loopbackHostname(host) || !serveOriginAllowed(r) {
			http.Error(w, "request not allowed", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func serveOriginAllowed(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	return origin == "" || origin == "https://chatgpt.com" || origin == "http://"+r.Host
}

func cookieSyncServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
	}
}
