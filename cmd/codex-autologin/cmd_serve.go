package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"

	"codex-autologin/internal/session"
)

type BrowserCookie struct {
	Name     string `json:"name"`
	Value    string `json:"value"`
	Domain   string `json:"domain"`
	Path     string `json:"path"`
	Secure   bool   `json:"secure"`
	HTTPOnly bool   `json:"httpOnly"`
}

func handleServe(args []string, store *session.Store, opts cliOptions) {
	if store == nil {
		fmt.Fprintln(os.Stderr, "error: session store unavailable")
		os.Exit(1)
	}
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	port := fs.Int("port", 8765, "HTTP server port")
	bind := fs.String("bind", "127.0.0.1", "Bind address")
	email := fs.String("email", "", "Account email")
	fs.StringVar(email, "e", "", "Alias for --email")
	_ = fs.Parse(args)

	addr, err := serveAddress(*bind, *port)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	targetEmail := resolveServeEmail(fs.Args(), *email, opts.email)
	targetEmail, err = chooseServeAccount(store, targetEmail, selectServeAccountTTY)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	if err := prepareServeSession(context.Background(), store, targetEmail, opts); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	server := buildServeMux(store, targetEmail, *port)
	fmt.Fprintf(os.Stderr, "Serving cookie sync on http://%s\n", addr)
	fmt.Fprintf(os.Stderr, "Install userscript: http://%s/userscript.user.js\n", addr)
	if err := cookieSyncServer(addr, server).ListenAndServe(); err != nil {
		fmt.Fprintf(os.Stderr, "server error: %v\n", err)
		os.Exit(1)
	}
}

func resolveServeEmail(args []string, flagEmail, optsEmail string) string {
	if flagEmail != "" {
		return strings.TrimSpace(flagEmail)
	}
	if len(args) > 0 && strings.TrimSpace(args[0]) != "" {
		return strings.TrimSpace(args[0])
	}
	return strings.TrimSpace(optsEmail)
}

func handleUserscript(args []string, _ cliOptions) {
	fs := flag.NewFlagSet("userscript", flag.ExitOnError)
	port := fs.Int("port", 8765, "HTTP server port")
	_ = fs.Parse(args)
	fmt.Print(renderUserscript(*port))
}

func buildServeMux(store *session.Store, defaultEmail string, port int) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/cookies", func(w http.ResponseWriter, r *http.Request) {
		handleCookiesEndpoint(w, r, store, defaultEmail)
	})
	mux.HandleFunc("/userscript.user.js", func(w http.ResponseWriter, _ *http.Request) {
		handleUserscriptEndpoint(w, port)
	})
	mux.HandleFunc("/chatgpt.user.js", func(w http.ResponseWriter, _ *http.Request) {
		handleUserscriptEndpoint(w, port)
	})
	mux.HandleFunc("/health", func(w http.ResponseWriter, _ *http.Request) {
		setCORSHeaders(w)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		handleRootEndpoint(w, r)
	})
	return restrictServeAccess(mux)
}

func handleRootEndpoint(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	setCORSHeaders(w)
	w.Header().Set("content-type", "text/plain; charset=utf-8")
	_, _ = fmt.Fprintf(w, "codex-autologin cookie server\nUserscript: http://%s/userscript.user.js\n", r.Host)
}

func handleCookiesEndpoint(w http.ResponseWriter, r *http.Request, store *session.Store, defaultEmail string) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	email := r.URL.Query().Get("email")
	if email == "" {
		email = defaultEmail
	}
	sess, found, err := loadServeSession(store, email)
	if errors.Is(err, session.ErrMultipleAccounts) {
		http.Error(w, `{"error":"account matches multiple saved accounts"}`, http.StatusConflict)
		return
	}
	if err != nil {
		http.Error(w, `{"error":"could not read saved accounts"}`, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, `{"error":"session not found"}`, http.StatusNotFound)
		return
	}
	if strings.TrimSpace(sess.CookieHeader) == "" {
		http.Error(w, `{"error":"no saved session for this account"}`, http.StatusNotFound)
		return
	}
	cookies := ParseBrowserCookies(sess.CookieHeader)
	sessionNames, err := sessionCookieNames(store)
	if err != nil {
		http.Error(w, `{"error":"cannot read saved sessions"}`, http.StatusInternalServerError)
		return
	}
	w.Header().Set("content-type", "application/json")
	w.Header().Set("X-Codex-Account", sess.Email)
	w.Header().Set("X-Codex-Session-Cookies", strings.Join(sessionNames, ","))
	_ = json.NewEncoder(w).Encode(cookies)
}

func loadServeSession(store *session.Store, email string) (session.Session, bool, error) {
	matches, err := matchServeAccounts(store, email)
	if err != nil || len(matches) == 0 {
		return session.Session{}, false, err
	}
	if len(matches) > 1 {
		return session.Session{}, false, session.ErrMultipleAccounts
	}
	return matches[0], true, nil
}

func matchServeAccounts(store *session.Store, query string) ([]session.Session, error) {
	query = strings.ToLower(strings.TrimSpace(query))
	accounts, err := store.List()
	if err != nil || query == "" {
		return accounts, err
	}
	var matches []session.Session
	for _, account := range accounts {
		if account.Email == query {
			return []session.Session{account}, nil
		}
		if strings.Contains(account.Email, query) {
			matches = append(matches, account)
		}
	}
	return matches, nil
}

func chooseServeAccount(store *session.Store, query string, pick func([]session.Session) string) (string, error) {
	matches, err := matchServeAccounts(store, query)
	if err != nil {
		return "", err
	}
	if len(matches) == 0 {
		return "", fmt.Errorf("no saved account matches %q", query)
	}
	if len(matches) == 1 {
		return matches[0].Email, nil
	}
	if selected := pick(matches); selected != "" {
		return selected, nil
	}
	return "", errors.New("multiple accounts match; select an account in a terminal or specify more of the email")
}

func selectServeAccountTTY(accounts []session.Session) string {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return ""
	}
	defer func() { _ = tty.Close() }()
	return promptServeAccount(accounts, tty, tty)
}

func promptServeAccount(accounts []session.Session, input io.Reader, output io.Writer) string {
	_, _ = fmt.Fprintln(output, "Select an account:")
	for i, account := range accounts {
		_, _ = fmt.Fprintf(output, "  %d) %s\n", i+1, account.Email)
	}
	scanner := bufio.NewScanner(input)
	for {
		_, _ = fmt.Fprintf(output, "Select account [1-%d] (or q to cancel): ", len(accounts))
		if !scanner.Scan() || strings.EqualFold(strings.TrimSpace(scanner.Text()), "q") {
			return ""
		}
		index, err := strconv.Atoi(strings.TrimSpace(scanner.Text()))
		if err == nil && index >= 1 && index <= len(accounts) {
			return accounts[index-1].Email
		}
		_, _ = fmt.Fprintln(output, "Invalid selection. Try again.")
	}
}

func handleUserscriptEndpoint(w http.ResponseWriter, port int) {
	setCORSHeaders(w)
	w.Header().Set("content-type", "application/javascript; charset=utf-8")
	_, _ = w.Write([]byte(renderUserscript(port)))
}

func setCORSHeaders(w http.ResponseWriter) {
	w.Header().Set("access-control-allow-origin", "*")
	w.Header().Set("access-control-allow-methods", "GET, OPTIONS")
	w.Header().Set("access-control-allow-headers", "content-type")
}

func isIgnoredBrowserCookie(name string) bool {
	lower := strings.ToLower(name)
	if strings.HasPrefix(lower, "__cf") || strings.HasPrefix(lower, "_cf") {
		return true
	}
	return strings.HasPrefix(lower, "__host-usc")
}

func ParseBrowserCookies(cookieHeader string) []BrowserCookie {
	var cookies []BrowserCookie
	parts := strings.Split(cookieHeader, ";")
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		eq := strings.IndexByte(part, '=')
		if eq <= 0 {
			continue
		}
		name := strings.TrimSpace(part[:eq])
		if isIgnoredBrowserCookie(name) {
			continue
		}
		cookies = append(cookies, BrowserCookie{
			Name:     name,
			Value:    strings.TrimSpace(part[eq+1:]),
			Domain:   "chatgpt.com",
			Path:     "/",
			Secure:   true,
			HTTPOnly: true,
		})
	}
	return cookies
}

func renderUserscript(port int) string {
	return fmt.Sprintf(`// ==UserScript==
// @name         ChatGPT Auto-Sync Cookies
// @namespace    codex-autologin
// @version      1.5.0
// @description  Automatically sync ChatGPT session cookies from codex-autologin
// @match        https://chatgpt.com/*
// @grant        GM_cookie
// @grant        GM_xmlhttpRequest
// @connect      127.0.0.1
// @run-at       document-start
// ==/UserScript==

(function() {
    'use strict';

    const SERVER_URL = 'http://127.0.0.1:%d/cookies';

    function showBanner(msg, bg) {
        let el = document.getElementById('codex-sync-banner');
        if (!el) {
            el = document.createElement('div');
            el.id = 'codex-sync-banner';
            el.style.cssText = 'position:fixed;top:12px;right:12px;z-index:9999999;padding:10px 16px;color:#fff;border-radius:6px;font-family:-apple-system,BlinkMacSystemFont,sans-serif;font-size:13px;box-shadow:0 4px 16px rgba(0,0,0,0.4);font-weight:500;';
            document.documentElement.appendChild(el);
        }
        el.style.background = bg || '#10a37f';
        el.textContent = msg;
    }

    function setCookie(c) {
        return new Promise((resolve) => {
            const details = {
                url: 'https://chatgpt.com/',
                name: c.name,
                value: c.value,
                path: '/',
                secure: true,
                httpOnly: true
            };
            if (!c.name.startsWith('__Host-')) {
                details.domain = 'chatgpt.com';
            }
            GM_cookie.set(details, (error) => {
                if (!error) {
                    resolve({ name: c.name, ok: true });
                    return;
                }
                details.httpOnly = false;
                GM_cookie.set(details, (retryError) => {
                    resolve(retryError ? { name: c.name, error: retryError } : { name: c.name, ok: true });
                });
            });
        });
    }

    function deleteSessionCookie(name) {
        return new Promise((resolve) => {
            GM_cookie.delete({ url: 'https://chatgpt.com/', name: name }, (error) => {
                resolve(error ? { name: name, error: error } : { name: name, ok: true });
            });
        });
    }

    function sessionCookieNames(responseHeaders, targetCookies) {
        const match = /^x-codex-session-cookies:\s*(.*)$/im.exec(responseHeaders || '');
        const names = match ? match[1].split(',') : targetCookies.map(c => c.name);
        return [...new Set(names.map(name => name.trim()).filter(name =>
            /^__Secure-next-auth\.session-token(?:\.\d+)?$/.test(name)
        ))];
    }

    async function checkAuthSession() {
        try {
            const res = await fetch('https://chatgpt.com/api/auth/session', { credentials: 'include' });
            if (res.status === 200) {
                const data = await res.json();
                if (data && !data.error && data.accessToken && data.user && data.user.email) {
                    return data.user.email;
                }
            }
        } catch {}
        return null;
    }

    async function sync() {
        const activeUser = await checkAuthSession();
        GM_xmlhttpRequest({
            method: 'GET',
            url: SERVER_URL,
            onerror: function(err) {
                showBanner('Error: cannot connect to codex-autologin server (' + SERVER_URL + ')', '#ef4444');
            },
            onload: async function(res) {
                if (res.status !== 200) {
                    let message = 'Server returned HTTP ' + res.status;
                    try {
                        const response = JSON.parse(res.responseText);
                        if (typeof response.error === 'string') message = response.error;
                    } catch {}
                    showBanner(message, '#ef4444');
                    return;
                }
                const match = /^x-codex-account:\s*(.+)\s*$/im.exec(res.responseHeaders || '');
                if (activeUser && match && activeUser.toLowerCase() === match[1].trim().toLowerCase()) {
                    return;
                }
                showBanner('Syncing cookies from codex-autologin...', '#2b2c2f');
                let targetCookies;
                try {
                    targetCookies = JSON.parse(res.responseText);
                } catch {
                    showBanner('Invalid cookie JSON from server', '#ef4444');
                    return;
                }

                const removed = await Promise.all(sessionCookieNames(res.responseHeaders, targetCookies).map(deleteSessionCookie));
                const failedRemovals = removed.filter(r => r.error);
                if (failedRemovals.length) {
                    console.warn('[codex-autologin] Failed to remove session cookies:', failedRemovals);
                    showBanner('Could not remove previous session cookies. Check console.', '#ef4444');
                    return;
                }

                const results = await Promise.all(targetCookies.map(setCookie));
                const failed = results.filter(r => r.error);
                if (failed.length > 0) {
                    console.warn('[codex-autologin] Some cookies failed:', failed);
                    showBanner('Could not apply session cookies. Check console.', '#ef4444');
                    return;
                }

                const user = await checkAuthSession();
                if (user && (!match || user.toLowerCase() === match[1].trim().toLowerCase())) {
                    showBanner('Logged in as ' + user + '! Reloading...', '#10a37f');
                    setTimeout(() => {
                        location.href = 'https://chatgpt.com/';
                    }, 600);
                } else {
                    showBanner('Cookies applied, but session not recognized. Check console.', '#f59e0b');
                }
            }
        });
    }

    sync();
})();
`, port)
}
