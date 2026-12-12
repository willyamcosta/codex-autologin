package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/google/uuid"

	"codex-autologin/internal/sentinel"
)

func (f *loginFlow) loginSentinelToken(ctx context.Context) (string, error) {
	return f.sentinelToken(ctx, "login_or_signup")
}

func (f *loginFlow) sentinelToken(ctx context.Context, flowName string) (string, error) {
	prepared, err := f.prepareLoginSentinel(ctx, flowName)
	if err != nil {
		return "", err
	}
	proof, err := f.solveLoginProof(prepared.ProofOfWork)
	if err != nil {
		return "", err
	}
	var t *string
	if prepared.Turnstile != nil && prepared.Turnstile.DX != "" {
		t = &prepared.Turnstile.DX
	}
	envelope := sentinelTokenEnvelope{
		C: prepared.Token, Flow: flowName, ID: f.deviceID, P: proof, T: t,
	}
	encoded, err := json.Marshal(envelope)
	if err != nil {
		return "", fmt.Errorf("encode sentinel token: %w", err)
	}
	return string(encoded), nil
}

func (f *loginFlow) prepareLoginSentinel(ctx context.Context, flowName string) (loginSentinelResponse, error) {
	body, err := json.Marshal(loginSentinelRequest{
		Flow: flowName,
		ID:   f.deviceID,
		P:    f.environment.RequirementsToken(),
	})
	if err != nil {
		return loginSentinelResponse{}, fmt.Errorf("encode sentinel request: %w", err)
	}
	target := f.endpoints.Sentinel + "/backend-api/sentinel/req"
	req, err := f.newRequest(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return loginSentinelResponse{}, err
	}
	f.setFetchHeaders(req, f.endpoints.Auth+"/", "same-site")
	req.Header.Set("content-type", "application/json")
	req.Header.Set("origin", f.endpoints.Auth)
	return f.decodeLoginSentinel(req)
}

func (f *loginFlow) decodeLoginSentinel(req *http.Request) (loginSentinelResponse, error) {
	resp, body, err := f.send(req)
	if err != nil {
		return loginSentinelResponse{}, fmt.Errorf("sentinel request: %w", err)
	}
	if err := requireSuccess(resp, body); err != nil {
		return loginSentinelResponse{}, err
	}
	var decoded loginSentinelResponse
	if err := json.Unmarshal(body, &decoded); err != nil || decoded.Token == "" {
		return decoded, fmt.Errorf("decode sentinel response: %w", err)
	}
	return decoded, nil
}

func (f *loginFlow) solveLoginProof(challenge loginProofChallenge) (string, error) {
	if !challenge.Required {
		return "", nil
	}
	if challenge.Seed == "" || challenge.Difficulty == "" {
		return "", errors.New("proof challenge missing seed or difficulty")
	}
	proof := f.environment.SolveProofOfWork(sentinel.ProofChallenge{
		Seed: challenge.Seed, Difficulty: challenge.Difficulty,
	})
	return proof, nil
}

type passwordVerifyResponse struct {
	ContinueURL string `json:"continue_url"`
	Method      string `json:"method"`
	Page        struct {
		Type    string `json:"type"`
		Payload struct {
			FactorID string `json:"factor_id"`
		} `json:"payload"`
	} `json:"page"`
}

type passwordVerifyResult struct {
	ContinueURL string
	FactorID    string
}

func (f *loginFlow) authorizeContinue(ctx context.Context, email, sentinelToken string) (string, error) {
	payload := authorizeContinueRequest{
		Username: authorizeUsername{Kind: "email", Value: email},
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("encode authorize continue request: %w", err)
	}
	req, err := f.newRequest(ctx, http.MethodPost, f.endpoints.Auth+"/api/accounts/authorize/continue", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	if err := f.setAuthActionHeaders(req, f.endpoints.Auth+"/log-in", sentinelToken); err != nil {
		return "", err
	}
	return f.decodeContinueResponse(req, "authorize continue")
}

func (f *loginFlow) verifyPassword(ctx context.Context, password, sentinelToken string) (passwordVerifyResult, error) {
	body, err := json.Marshal(passwordRequest{Password: password})
	if err != nil {
		return passwordVerifyResult{}, fmt.Errorf("encode password request: %w", err)
	}
	req, err := f.newRequest(ctx, http.MethodPost, f.endpoints.Auth+"/api/accounts/password/verify", bytes.NewReader(body))
	if err != nil {
		return passwordVerifyResult{}, err
	}
	if err := f.setAuthActionHeaders(req, f.endpoints.Auth+"/log-in/password", sentinelToken); err != nil {
		return passwordVerifyResult{}, err
	}
	return f.decodePasswordResponse(req)
}

func (f *loginFlow) setAuthActionHeaders(req *http.Request, referer, sentinelToken string) error {
	invocationID, err := uuid.NewRandom()
	if err != nil {
		return fmt.Errorf("generate invocation id: %w", err)
	}
	navigationID, err := uuid.NewRandom()
	if err != nil {
		return fmt.Errorf("generate navigation id: %w", err)
	}
	f.setFetchHeaders(req, referer, "same-origin")
	req.Header.Set("accept", "application/json")
	req.Header.Set("content-type", "application/json")
	req.Header.Set("openai-sentinel-token", sentinelToken)
	req.Header.Set("origin", f.endpoints.Auth)
	req.Header.Set("x-access-flow-invocation-id", invocationID.String())
	req.Header.Set("x-openai-document-navigation-id", navigationID.String())
	return nil
}

func (f *loginFlow) decodeContinueResponse(req *http.Request, action string) (string, error) {
	resp, body, err := f.send(req)
	if err != nil {
		return "", fmt.Errorf("%s: %w", action, err)
	}
	if err := requireSuccess(resp, body); err != nil {
		return "", err
	}
	var decoded passwordResponse
	if err := json.Unmarshal(body, &decoded); err != nil || decoded.ContinueURL == "" {
		return "", fmt.Errorf("decode %s response: %w", action, err)
	}
	return decoded.ContinueURL, nil
}

func (f *loginFlow) decodePasswordResponse(req *http.Request) (passwordVerifyResult, error) {
	resp, body, err := f.send(req)
	if err != nil {
		return passwordVerifyResult{}, fmt.Errorf("verify password: %w", err)
	}
	if err := requireSuccess(resp, body); err != nil {
		return passwordVerifyResult{}, err
	}
	var decoded passwordVerifyResponse
	if err := json.Unmarshal(body, &decoded); err != nil || decoded.ContinueURL == "" {
		return passwordVerifyResult{}, fmt.Errorf("decode password response: %w", err)
	}
	return passwordVerifyResult{
		ContinueURL: decoded.ContinueURL,
		FactorID:    decoded.Page.Payload.FactorID,
	}, nil
}

type continuationKind int

const (
	continuationComplete continuationKind = iota
	continuationEmail
	continuationPassword
	continuationEmailOTP
	continuationTOTP
	continuationPasswordReset
	continuationChooseAccount
	continuationPhone
	continuationPhoneOTP
	continuationUnsupported
)

type continuationLanding struct {
	kind continuationKind
	url  *url.URL
	body []byte
}

func (f *loginFlow) followContinuation(ctx context.Context, target string) (continuationLanding, error) {
	parsedTarget, err := url.Parse(target)
	if err == nil && isCallbackURL(parsedTarget) {
		return continuationLanding{kind: continuationComplete, url: parsedTarget}, nil
	}
	resp, body, err := f.navigate(ctx, target, f.endpoints.Auth+"/log-in/password", f.continuationNavigationAllowed)
	if err != nil {
		if resp != nil && resp.Request != nil && resp.Request.URL != nil && isCallbackURL(resp.Request.URL) {
			return continuationLanding{kind: continuationComplete, url: resp.Request.URL}, nil
		}
		return continuationLanding{}, fmt.Errorf("follow continuation: %w", err)
	}
	return classifyAuthLanding(resp, body, f.endpoints.Auth)
}

func classifyAuthLanding(resp *http.Response, body []byte, authOrigin string) (continuationLanding, error) {
	if loc := resp.Header.Get("Location"); loc != "" {
		if locURL, err := url.Parse(loc); err == nil && isCallbackURL(locURL) {
			return continuationLanding{kind: continuationComplete, url: locURL}, nil
		}
	}
	reqURL := resp.Request.URL
	if kind := phoneLandingKind(reqURL, authOrigin); kind != continuationUnsupported {
		return continuationLanding{kind: kind, url: reqURL, body: body}, nil
	}
	if isCallbackURL(reqURL) {
		return continuationLanding{kind: continuationComplete, url: reqURL}, nil
	}
	if isConsentPage(reqURL, authOrigin) {
		return continuationLanding{kind: continuationChooseAccount, url: reqURL, body: body}, nil
	}
	if emailVerificationPage(reqURL, authOrigin) {
		return continuationLanding{kind: continuationEmailOTP, url: reqURL}, nil
	}
	if mfaChallengePage(reqURL, authOrigin) {
		return continuationLanding{kind: continuationTOTP, url: reqURL}, nil
	}
	if passwordResetPage(reqURL, authOrigin) {
		return continuationLanding{kind: continuationPasswordReset, url: reqURL}, nil
	}
	if passwordPage(reqURL, authOrigin) {
		return continuationLanding{kind: continuationPassword, url: reqURL}, nil
	}
	if emailLoginPage(reqURL, authOrigin) {
		return continuationLanding{kind: continuationEmail, url: reqURL}, nil
	}
	if err := requireSuccess(resp, body); err != nil {
		return continuationLanding{}, err
	}
	return continuationLanding{kind: continuationUnsupported, url: reqURL, body: body}, nil
}

func passwordResetPage(target *url.URL, authOrigin string) bool {
	if target == nil || !sameOrigin(target.String(), authOrigin) {
		return false
	}
	p := strings.TrimSuffix(target.EscapedPath(), "/")
	return p == "/reset-password/new-password" || p == "/password-reset/new-password"
}

func emailLoginPage(target *url.URL, authOrigin string) bool {
	if target == nil || !sameOrigin(target.String(), authOrigin) {
		return false
	}
	p := strings.TrimSuffix(target.EscapedPath(), "/")
	return p == "/log-in" || p == "/u/login/identifier"
}

func isConsentPage(target *url.URL, authOrigin string) bool {
	if target == nil || !sameOrigin(target.String(), authOrigin) {
		return false
	}
	p := target.EscapedPath()
	return strings.Contains(p, "choose-an-account") || strings.HasPrefix(p, "/sign-in-with-chatgpt/") || strings.TrimSuffix(p, "/") == "/workspace"
}

func (f *loginFlow) continuationNavigationAllowed(_, next *url.URL) bool {
	if isCallbackURL(next) {
		return false
	}
	return sameOrigin(next.String(), f.endpoints.Auth)
}

func emailVerificationPage(target *url.URL, authOrigin string) bool {
	if target == nil || !sameOrigin(target.String(), authOrigin) {
		return false
	}
	return strings.TrimSuffix(target.EscapedPath(), "/") == "/email-verification"
}

func passwordPage(target *url.URL, authOrigin string) bool {
	if target == nil || !sameOrigin(target.String(), authOrigin) {
		return false
	}
	p := strings.TrimSuffix(target.EscapedPath(), "/")
	return p == "/log-in/password" || p == "/password" || strings.Contains(p, "password")
}
