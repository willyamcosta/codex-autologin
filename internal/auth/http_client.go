package auth

import (
	"net/http"
	"time"
)

func (c *Client) requestTimeout() time.Duration {
	if c.timeout > 0 {
		return c.timeout
	}
	return defaultTimeout
}

func (c *Client) apiClient() *http.Client {
	return &http.Client{
		Transport: c.transport,
		Timeout:   c.requestTimeout(),
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}
