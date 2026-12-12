package auth

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"

	"codex-autologin/internal/sentinel"
)

const (
	defaultTimeout   = 60 * time.Second
	maxResponseBytes = 2 << 20
)

type Client struct {
	transport   http.RoundTripper
	jar         http.CookieJar
	endpoints   endpointSet
	environment sentinel.Environment
	timeout     time.Duration
}

func NewClient(env sentinel.Environment) *Client {
	return NewClientWithTransport(http.DefaultTransport, env)
}

func NewClientWithTransport(transport http.RoundTripper, env sentinel.Environment) *Client {
	jar, _ := cookiejar.New(&cookiejar.Options{PublicSuffixList: publicsuffix.List})
	return &Client{
		transport:   transport,
		jar:         jar,
		endpoints:   productionEndpoints,
		environment: env,
		timeout:     defaultTimeout,
	}
}

func (c *Client) PopulateCookies(origin, cookieHeader string) error {
	u, err := url.Parse(origin)
	if err != nil {
		return err
	}
	pairs := strings.Split(cookieHeader, ";")
	cookies := make([]*http.Cookie, 0, len(pairs))
	for _, p := range pairs {
		trimmed := strings.TrimSpace(p)
		if trimmed == "" {
			continue
		}
		k, v, found := strings.Cut(trimmed, "=")
		if !found {
			continue
		}
		cookies = append(cookies, &http.Cookie{
			Name:  strings.TrimSpace(k),
			Value: strings.TrimSpace(v),
		})
	}
	if c.jar != nil {
		c.jar.SetCookies(u, cookies)
	}
	return nil
}

type loginFlow struct {
	http                   *http.Client
	jar                    http.CookieJar
	endpoints              endpointSet
	environment            sentinel.Environment
	deviceID               string
	totp                   *totpConfig
	now                    func() time.Time
	passwordSetupRequested bool
}

func (c *Client) newFlow() (*loginFlow, error) {
	jar := c.jar
	if jar == nil {
		var err error
		jar, err = cookiejar.New(&cookiejar.Options{PublicSuffixList: publicsuffix.List})
		if err != nil {
			return nil, fmt.Errorf("create cookie jar: %w", err)
		}
	}
	flow := &loginFlow{
		jar:         jar,
		endpoints:   c.endpoints,
		environment: c.environment,
		now:         time.Now,
	}
	flow.http = &http.Client{
		Transport: c.transport,
		Jar:       jar,
		Timeout:   c.requestTimeout(),
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return flow, nil
}

func (f *loginFlow) resetJar() {
	jar, _ := cookiejar.New(&cookiejar.Options{PublicSuffixList: publicsuffix.List})
	f.jar = jar
	f.http.Jar = jar
	f.deviceID = ""
}

func (f *loginFlow) newRequest(ctx context.Context, method, target string, body io.Reader) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, target, body)
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	return req, nil
}

func (f *loginFlow) send(req *http.Request) (*http.Response, []byte, error) {
	resp, err := f.http.Do(req)
	if err != nil {
		return nil, nil, fmt.Errorf("%s %s: %w", req.Method, req.URL.Hostname(), unwrapRequestError(err))
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	_ = resp.Body.Close()
	if err != nil {
		return nil, nil, fmt.Errorf("read response: %w", err)
	}
	if len(body) > maxResponseBytes {
		return nil, nil, errors.New("response exceeded maximum size")
	}
	return resp, body, nil
}

func unwrapRequestError(err error) error {
	for {
		var requestError *url.Error
		if !errors.As(err, &requestError) {
			return err
		}
		err = requestError.Err
	}
}

func (f *loginFlow) setFetchHeaders(req *http.Request, referer, site string) {
	req.Header = f.fetchHeaders(referer, site)
}

func (f *loginFlow) fetchHeaders(referer, site string) http.Header {
	h := make(http.Header)
	f.setCommonHeaders(h)
	h.Set("accept", "application/json, text/plain, */*")
	h.Set("referer", referer)
	h.Set("sec-fetch-dest", "empty")
	h.Set("sec-fetch-mode", "cors")
	h.Set("sec-fetch-site", site)
	return h
}

func (f *loginFlow) setNavigationHeaders(req *http.Request, referer, site string) {
	f.setCommonHeaders(req.Header)
	req.Header.Set("accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8")
	if referer != "" {
		req.Header.Set("referer", referer)
	}
	req.Header.Set("sec-fetch-dest", "document")
	req.Header.Set("sec-fetch-mode", "navigate")
	req.Header.Set("sec-fetch-site", site)
	req.Header.Set("sec-fetch-user", "?1")
	req.Header.Set("upgrade-insecure-requests", "1")
}

func (f *loginFlow) setCommonHeaders(h http.Header) {
	h.Set("accept-language", "en-US,en;q=0.9")
	h.Set("priority", "u=1, i")
	if major := chromiumMajor(f.environment.UserAgent); major != "" {
		h.Set("sec-ch-ua", fmt.Sprintf(`"Not(A:Brand";v="99", "Google Chrome";v="%s", "Chromium";v="%s"`, major, major))
	}
	h.Set("sec-ch-ua-mobile", "?0")
	h.Set("sec-ch-ua-platform", `"Linux"`)
	h.Set("user-agent", f.environment.UserAgent)
}

func chromiumMajor(ua string) string {
	_, ver, found := strings.Cut(ua, "Chrome/")
	if !found {
		return ""
	}
	major, _, _ := strings.Cut(ver, ".")
	return major
}

func requireSuccess(resp *http.Response, _ []byte) error {
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}
	return fmt.Errorf("%s %s: HTTP %d", resp.Request.Method, resp.Request.URL.Hostname(), resp.StatusCode)
}

func sameOrigin(raw, origin string) bool {
	u1, err1 := url.Parse(raw)
	u2, err2 := url.Parse(origin)
	return err1 == nil && err2 == nil && u1.Scheme == u2.Scheme && u1.Host == u2.Host
}

func isOpenAIOrigin(u *url.URL) bool {
	if u == nil || u.Scheme != "https" || u.User != nil || (u.Port() != "" && u.Port() != "443") {
		return false
	}
	h := u.Hostname()
	return h == "chatgpt.com" || h == "auth.openai.com" || strings.HasSuffix(h, ".openai.com") || strings.HasSuffix(h, ".chatgpt.com")
}

func (f *loginFlow) chatgptNavigationAllowed(_, next *url.URL) bool {
	if isCallbackURL(next) {
		return false
	}
	return sameOrigin(next.String(), f.endpoints.Chat) || sameOrigin(next.String(), f.endpoints.Auth) || isOpenAIOrigin(next)
}
