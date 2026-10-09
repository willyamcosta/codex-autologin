package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
)

const maxNavigationRedirects = 20

type navigationPolicy func(current, next *url.URL) bool

func (f *loginFlow) navigate(ctx context.Context, target, referer string, allowed navigationPolicy) (*http.Response, []byte, error) {
	current, err := url.Parse(target)
	if err != nil {
		return nil, nil, fmt.Errorf("parse navigation target %q: %w", target, err)
	}
	if !allowed(nil, current) {
		return nil, nil, errors.New("navigation destination not allowed")
	}
	return f.followNavigation(ctx, current, referer, allowed)
}

func (f *loginFlow) followNavigation(ctx context.Context, current *url.URL, referer string, allowed navigationPolicy) (*http.Response, []byte, error) {
	for redirects := 0; redirects <= maxNavigationRedirects; redirects++ {
		resp, body, err := f.navigationHop(ctx, current, referer)
		if err != nil || !isNavigationRedirect(resp.StatusCode) {
			return resp, body, err
		}
		next, err := navigationLocation(resp)
		if err != nil {
			return resp, body, navigationDestinationError(resp, next, err)
		}
		if isCallbackURL(next) {
			return resp, body, nil
		}
		if !allowed(current, next) {
			return resp, body, navigationDestinationError(resp, next, nil)
		}
		referer, current = current.String(), next
	}
	return nil, nil, errors.New("login exceeded 20 redirects")
}

func (f *loginFlow) navigationHop(ctx context.Context, target *url.URL, referer string) (*http.Response, []byte, error) {
	req, err := f.newRequest(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return nil, nil, err
	}
	f.setNavigationHeaders(req, referer, navigationSite(referer, target.String()))
	return f.send(req)
}

func navigationLocation(resp *http.Response) (*url.URL, error) {
	loc, err := resp.Location()
	if errors.Is(err, http.ErrNoLocation) {
		return nil, errors.New("redirect response missing Location header")
	}
	if err != nil {
		return nil, fmt.Errorf("resolve redirect: %w", err)
	}
	if loc.Scheme == "" || loc.Host == "" {
		return nil, fmt.Errorf("expected absolute destination: %s", loc.String())
	}
	return loc, nil
}

func navigationDestinationError(resp *http.Response, target *url.URL, cause error) error {
	if cause != nil {
		return fmt.Errorf("follow %s redirect from %s: %w", resp.Request.Method, resp.Request.URL, cause)
	}
	return fmt.Errorf("destination not allowed: %s", target)
}

func isNavigationRedirect(status int) bool {
	return status == http.StatusMovedPermanently || status == http.StatusFound ||
		status == http.StatusSeeOther || status == http.StatusTemporaryRedirect || status == http.StatusPermanentRedirect
}

func navigationSite(referer, target string) string {
	if referer == "" {
		return "none"
	}
	if sameOrigin(referer, target) {
		return "same-origin"
	}
	return "cross-site"
}
