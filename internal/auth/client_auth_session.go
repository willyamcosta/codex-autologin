package auth

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
)

func (f *loginFlow) fetchClientAuthSession(ctx context.Context, referer string) (*clientAuthSessionData, error) {
	req, err := f.newRequest(ctx, http.MethodGet, f.endpoints.Auth+"/api/accounts/client_auth_session_dump", nil)
	if err != nil {
		return nil, err
	}
	f.setFetchHeaders(req, referer, "same-origin")
	resp, raw, err := f.send(req)
	if err != nil {
		return nil, fmt.Errorf("read authentication session: %w", err)
	}
	if err := requireSuccess(resp, raw); err != nil {
		return nil, err
	}
	return decodeClientAuthSession(raw)
}

func decodeClientAuthSession(raw []byte) (*clientAuthSessionData, error) {
	var decoded struct {
		Session *clientAuthSessionData `json:"client_auth_session"`
	}
	if err := json.Unmarshal(raw, &decoded); err != nil {
		return nil, fmt.Errorf("decode authentication session: %w", err)
	}
	if decoded.Session == nil {
		return nil, fmt.Errorf("authentication session is missing")
	}
	return decoded.Session, nil
}
