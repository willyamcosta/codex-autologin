package auth

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"
)

type ResumableFlow interface {
	Resume(context.Context, ChallengeResponse) (Outcome, error)
	Credentials() Credentials
	ExpiresAt() time.Time
	Cancel()
}

type Flow struct {
	mu                     sync.Mutex
	client                 *Client
	protocol               *loginFlow
	credentials            Credentials
	authURL                string
	oauthStarted           bool
	passwordAttempted      bool
	continueURL            string
	challenge              *Challenge
	factorID               string
	mfaURL                 *url.URL
	expiresAt              time.Time
	terminal               bool
	chatGPTCallbackHandled bool
}

func (c *Client) Start(ctx context.Context, authURL string, creds Credentials) (*Flow, Outcome, error) {
	if authURL != "" {
		if err := ValidateOAuthURL(authURL); err != nil {
			return nil, Outcome{}, err
		}
	}
	protocol, err := c.newFlow()
	if err != nil {
		return nil, Outcome{}, err
	}
	flow := &Flow{
		client:      c,
		protocol:    protocol,
		credentials: creds,
		authURL:     authURL,
		expiresAt:   time.Now().Add(flowLifetime),
	}
	if creds.TOTPSecret != "" {
		if err := protocol.configureTOTP(creds.TOTPSecret); err != nil {
			return flow, Outcome{}, err
		}
	}
	outcome, err := flow.advanceCredentials(ctx)
	return flow, outcome, err
}

func (f *loginFlow) configureTOTP(secret string) error {
	cfg, err := parseTOTP(secret)
	if err != nil {
		return fmt.Errorf("configure totp: %w", err)
	}
	f.totp = cfg
	return nil
}

func (f *Flow) Credentials() Credentials {
	return f.credentials
}

func (f *Flow) ExpiresAt() time.Time {
	return f.expiresAt
}

func (f *Flow) UsedPassword() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.passwordAttempted
}

func (f *Flow) Cancel() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.terminal = true
}

func (f *Flow) Resume(ctx context.Context, res ChallengeResponse) (Outcome, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.terminal {
		return Outcome{}, errors.New("login flow ended")
	}
	if time.Now().After(f.expiresAt) {
		f.terminal = true
		return Outcome{}, ErrFlowExpired
	}
	if f.challenge == nil {
		return Outcome{}, errors.New("no pending challenge")
	}
	return f.resumeChallenge(ctx, res)
}

func (f *Flow) advanceCredentials(ctx context.Context) (Outcome, error) {
	if !f.oauthStarted && f.authURL != "" {
		outcome, done, err := f.tryAuthorizeURL(ctx)
		if done || err != nil {
			return outcome, err
		}
		f.protocol.resetJar()
	}
	if f.continueURL == "" {
		return f.startChatGPTBootstrap(ctx)
	}
	if f.credentials.Password == "" {
		return f.await(ChallengePassword, InputPassword, f.continueURL), nil
	}
	return f.submitPassword(ctx)
}

func (f *Flow) tryAuthorizeURL(ctx context.Context) (Outcome, bool, error) {
	landing, err := f.protocol.startOAuth(ctx, f.authURL)
	if err != nil {
		return Outcome{}, false, err
	}
	f.oauthStarted = true
	if landing.kind == continuationComplete {
		outcome, err := f.finish(ctx, landing.url)
		return outcome, true, err
	}
	if landing.kind == continuationChooseAccount {
		outcome, err := f.finishConsent(ctx, landing.url, landing.body)
		return outcome, true, err
	}
	if f.shouldContinueInOAuth(landing.kind) {
		outcome, err := f.handleContinuationLanding(ctx, landing)
		return outcome, true, err
	}
	return Outcome{}, false, nil
}

func (f *Flow) shouldContinueInOAuth(kind continuationKind) bool {
	if f.credentials.Email == "" {
		return false
	}
	switch kind {
	case continuationPassword, continuationPasswordReset, continuationTOTP, continuationEmailOTP:
		return true
	case continuationEmail:
		return hasPromptLogin(f.authURL)
	default:
		return false
	}
}

func hasPromptLogin(rawURL string) bool {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	return parsed.Query().Get("prompt") == "login"
}

func (f *Flow) submitEmail(ctx context.Context) (Outcome, error) {
	token, err := f.protocol.sentinelToken(ctx, "authorize_continue")
	if err != nil {
		return Outcome{}, err
	}
	continueURL, err := f.protocol.authorizeContinue(ctx, f.credentials.Email, token)
	if err != nil {
		return Outcome{}, err
	}
	f.continueURL = continueURL
	return f.follow(ctx, continueURL)
}

func (f *Flow) startChatGPTBootstrap(ctx context.Context) (Outcome, error) {
	if strings.TrimSpace(f.credentials.Email) == "" {
		return f.await(ChallengeEmail, InputEmail, f.protocol.endpoints.Auth+"/log-in"), nil
	}
	landingURL, err := f.protocol.bootstrapChatGPT(ctx, f.credentials.Email)
	if err != nil {
		return Outcome{}, err
	}
	f.continueURL = landingURL
	if strings.Contains(landingURL, "email-verification") || strings.Contains(landingURL, "email-otp") {
		return f.await(ChallengeEmailOTP, InputCode, landingURL), nil
	}
	if strings.Contains(landingURL, "mfa-challenge") {
		return f.await(ChallengeTOTP, InputCode, landingURL), nil
	}
	if f.credentials.Password == "" {
		return f.await(ChallengePassword, InputPassword, landingURL), nil
	}
	return f.submitPassword(ctx)
}

func (f *Flow) submitPassword(ctx context.Context) (Outcome, error) {
	f.passwordAttempted = true
	token, err := f.protocol.loginSentinelToken(ctx)
	if err != nil {
		return Outcome{}, err
	}
	result, err := f.protocol.verifyPassword(ctx, f.credentials.Password, token)
	if err != nil {
		return Outcome{}, err
	}
	f.factorID = result.FactorID
	f.continueURL = result.ContinueURL
	if strings.Contains(result.ContinueURL, "email-verification") || strings.Contains(result.ContinueURL, "email-otp") {
		return f.await(ChallengeEmailOTP, InputCode, result.ContinueURL), nil
	}
	if result.FactorID != "" {
		return f.advanceMFA(ctx, result)
	}
	return f.completeLoginAndAuthorize(ctx, result.ContinueURL)
}

func (f *Flow) advanceMFA(ctx context.Context, result passwordVerifyResult) (Outcome, error) {
	if f.protocol.totp != nil {
		code := f.protocol.totp.CodeAt(f.protocol.now())
		return f.resumeTOTP(ctx, ChallengeResponse{Code: code})
	}
	if f.credentials.Code != "" {
		return f.resumeTOTP(ctx, ChallengeResponse{Code: f.credentials.Code})
	}
	if f.credentials.TOTPSecret != "" {
		return f.resumeTOTP(ctx, ChallengeResponse{TOTPSecret: f.credentials.TOTPSecret})
	}
	return f.await(ChallengeTOTP, InputCode, result.ContinueURL), nil
}

func (f *Flow) resumeChallenge(ctx context.Context, res ChallengeResponse) (Outcome, error) {
	switch f.challenge.Kind {
	case ChallengeEmail:
		f.credentials.Email = strings.TrimSpace(res.Email)
		return f.advanceCredentials(ctx)
	case ChallengePassword:
		f.credentials.Password = res.Password
		return f.advanceCredentials(ctx)
	case ChallengePasswordReset:
		if !f.credentials.AddPassword {
			return Outcome{Challenge: f.challenge}, errors.New("password reset requires explicit consent")
		}
		f.credentials.Password = res.Password
		return f.submitPasswordReset(ctx)
	case ChallengeTOTP:
		return f.resumeTOTP(ctx, res)
	case ChallengeEmailOTP:
		return f.resumeEmailOTP(ctx, res)
	default:
		return Outcome{Challenge: f.challenge}, &ChallengeRequiredError{Challenge: *f.challenge}
	}
}

func (f *Flow) resumeTOTP(ctx context.Context, res ChallengeResponse) (Outcome, error) {
	code := strings.TrimSpace(res.Code)
	if code == "" && res.TOTPSecret != "" {
		cfg, err := parseTOTP(res.TOTPSecret)
		if err != nil {
			return Outcome{}, err
		}
		code = cfg.CodeAt(f.protocol.now())
	}
	if code == "" {
		return Outcome{Challenge: f.challenge}, errors.New("totp code required")
	}
	factorID := f.factorID
	if factorID == "" && f.mfaURL != nil {
		factorID = mfaFactorID(f.mfaURL)
	}
	nextURL, err := f.protocol.verifyTOTP(ctx, factorID, code, f.continueURL)
	if err != nil {
		return Outcome{}, err
	}
	return f.completeLoginAndAuthorize(ctx, nextURL)
}

func (f *Flow) resumeEmailOTP(ctx context.Context, res ChallengeResponse) (Outcome, error) {
	if res.Resend {
		return Outcome{Challenge: f.challenge}, f.protocol.resendEmailOTP(ctx)
	}
	code := strings.TrimSpace(res.Code)
	if code == "" {
		return Outcome{Challenge: f.challenge}, errors.New("email otp code required")
	}
	nextURL, err := f.protocol.verifyEmailOTP(ctx, code)
	if err != nil {
		return Outcome{}, err
	}
	return f.completeLoginAndAuthorize(ctx, nextURL)
}

func (f *Flow) completeLoginAndAuthorize(ctx context.Context, target string) (Outcome, error) {
	if strings.HasPrefix(target, "http://") && isCallbackURLParsed(target) {
		u, _ := url.Parse(target)
		return f.finish(ctx, u)
	}
	if sameOrigin(target, f.protocol.endpoints.Auth) {
		return f.follow(ctx, target)
	}
	if err := f.protocol.completeChatGPTSession(ctx, target); err != nil {
		return Outcome{}, err
	}
	if f.authURL == "" {
		sess, err := f.protocol.captureSession(ctx)
		if err != nil {
			return Outcome{}, err
		}
		f.terminal = true
		return Outcome{
			Session: &sess,
			Email:   f.credentials.Email,
		}, nil
	}
	landing, err := f.protocol.startOAuth(ctx, f.authURL)
	if err != nil {
		return Outcome{}, err
	}
	return f.handleContinuationLanding(ctx, landing)
}

func (f *Flow) finishConsent(ctx context.Context, chooseURL *url.URL, htmlBody []byte) (Outcome, error) {
	landing, err := f.protocol.completeCodexConsent(ctx, chooseURL, htmlBody, f.credentials.Email, f.credentials.Workspace)
	if err != nil {
		return Outcome{}, fmt.Errorf("complete codex consent: %w", err)
	}
	return f.handleContinuationLanding(ctx, landing)
}

func isCallbackURLParsed(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && isCallbackURL(u)
}

func (f *Flow) follow(ctx context.Context, target string) (Outcome, error) {
	landing, err := f.protocol.followContinuation(ctx, target)
	if err != nil {
		return Outcome{}, err
	}
	return f.handleContinuationLanding(ctx, landing)
}

func (f *Flow) handleContinuationLanding(ctx context.Context, landing continuationLanding) (Outcome, error) {
	switch landing.kind {
	case continuationComplete:
		return f.finishContinuation(ctx, landing.url)
	case continuationChooseAccount:
		return f.finishConsent(ctx, landing.url, landing.body)
	case continuationEmail:
		if f.credentials.Email == "" {
			return f.await(ChallengeEmail, InputEmail, landing.url.String()), nil
		}
		return f.submitEmail(ctx)
	case continuationPassword:
		f.continueURL = landing.url.String()
		if f.credentials.Password == "" {
			return f.await(ChallengePassword, InputPassword, f.continueURL), nil
		}
		return f.submitPassword(ctx)
	case continuationEmailOTP:
		if f.credentials.Password != "" && !f.passwordAttempted && !f.credentials.AddPassword {
			f.passwordAttempted = true
			if next, err := f.protocol.followContinuation(ctx, f.protocol.endpoints.Auth+"/log-in/password"); err == nil && next.kind == continuationPassword {
				return f.handleContinuationLanding(ctx, next)
			}
		}
		if f.credentials.Code != "" {
			return f.resumeEmailOTP(ctx, ChallengeResponse{Code: f.credentials.Code})
		}
		return f.await(ChallengeEmailOTP, InputCode, landing.url.String()), nil
	case continuationPasswordReset:
		f.continueURL = landing.url.String()
		if !f.credentials.AddPassword || f.credentials.Password == "" {
			return f.await(ChallengePasswordReset, InputPassword, f.continueURL), nil
		}
		return f.submitPasswordReset(ctx)
	case continuationTOTP:
		f.mfaURL = landing.url
		if f.protocol.totp != nil {
			return f.resumeTOTP(ctx, ChallengeResponse{Code: f.protocol.totp.CodeAt(f.protocol.now())})
		}
		if f.credentials.Code != "" {
			return f.resumeTOTP(ctx, ChallengeResponse{Code: f.credentials.Code})
		}
		return f.await(ChallengeTOTP, InputCode, landing.url.String()), nil
	default:
		return Outcome{}, fmt.Errorf("unexpected landing: %v", landing.url)
	}
}

func (f *Flow) finishContinuation(ctx context.Context, target *url.URL) (Outcome, error) {
	if target == nil || !sameOrigin(target.String(), f.protocol.endpoints.Chat) || target.Path != "/api/auth/callback/openai" {
		return f.finish(ctx, target)
	}
	if f.chatGPTCallbackHandled {
		return Outcome{}, errors.New("repeated chatgpt session callback")
	}
	f.chatGPTCallbackHandled = true
	return f.completeLoginAndAuthorize(ctx, target.String())
}

func (f *Flow) submitPasswordReset(ctx context.Context) (Outcome, error) {
	nextURL, err := f.protocol.changePassword(ctx, passwordChangeReset, f.credentials.Password)
	if err != nil {
		return Outcome{}, err
	}
	if passwordResetSuccessURL(nextURL, f.protocol.endpoints.Auth) {
		return f.restartAfterPasswordReset(ctx)
	}
	return f.completeLoginAndAuthorize(ctx, nextURL)
}

func (f *Flow) restartAfterPasswordReset(ctx context.Context) (Outcome, error) {
	f.protocol.resetJar()
	f.continueURL = ""
	f.passwordAttempted = false
	f.challenge = nil
	if f.authURL == "" {
		return f.startChatGPTBootstrap(ctx)
	}
	f.oauthStarted = false
	return f.advanceCredentials(ctx)
}

func (f *Flow) finish(ctx context.Context, callback *url.URL) (Outcome, error) {
	if err := f.validateCallback(callback); err != nil {
		return Outcome{}, err
	}
	sess, err := f.protocol.captureSession(ctx)
	if err != nil {
		return Outcome{}, err
	}
	f.terminal = true
	q := callback.Query()
	return Outcome{
		Session:     &sess,
		CallbackURL: callback.String(),
		Code:        q.Get("code"),
		State:       q.Get("state"),
		Email:       f.credentials.Email,
	}, nil
}

func (f *Flow) await(kind ChallengeKind, input ChallengeInput, dest string) Outcome {
	f.challenge = &Challenge{
		Kind:           kind,
		AcceptedInputs: []ChallengeInput{input},
		Destination:    dest,
	}
	return Outcome{Challenge: f.challenge}
}
