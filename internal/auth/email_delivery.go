package auth

import (
	"context"
	"fmt"
	"net/http"
)

func (f *Flow) continueEmailLogin(ctx context.Context, destination string) (Outcome, error) {
	if f.credentials.Password != "" && !f.passwordAttempted && !f.credentials.AddPassword {
		f.passwordAttempted = true
		landing, err := f.protocol.followContinuation(ctx, f.protocol.endpoints.Auth+"/log-in/password")
		if err == nil && landing.kind == continuationPassword {
			return f.handleContinuationLanding(ctx, landing)
		}
	}
	return f.awaitEmailOTP(ctx, destination)
}

func (f *Flow) awaitEmailOTP(ctx context.Context, destination string) (Outcome, error) {
	if !f.emailCodePrepared {
		if err := f.protocol.sendPendingEmailOTP(ctx); err != nil {
			return Outcome{}, err
		}
		f.emailCodePrepared = true
	}
	if f.credentials.Code != "" {
		return f.resumeEmailOTP(ctx, ChallengeResponse{Code: f.credentials.Code})
	}
	return f.await(ChallengeEmailOTP, InputCode, destination), nil
}

func (f *loginFlow) sendPendingEmailOTP(ctx context.Context) error {
	state, ok := f.clientAuthSessionFromCookie()
	if !ok {
		serverState, err := f.fetchClientAuthSession(ctx, f.endpoints.Auth+"/email-verification")
		if err != nil {
			return err
		}
		state = *serverState
	}
	if !state.EmailSendPending || state.SessionID == "" || state.Email == "" {
		return nil
	}
	mode := state.EmailVerificationMode
	if mode != "" && mode != "passwordless_login" && mode != "passwordless_signup" {
		return nil
	}
	token, err := f.sentinelToken(ctx, "authorize_continue")
	if err != nil {
		return fmt.Errorf("prepare email delivery: %w", err)
	}
	return f.sendPasswordlessEmail(ctx, token)
}

func (f *loginFlow) sendPasswordlessEmail(ctx context.Context, token string) error {
	req, err := f.newRequest(ctx, http.MethodPost, f.endpoints.Auth+"/api/accounts/passwordless/send-otp", nil)
	if err != nil {
		return err
	}
	if err := f.setAuthActionHeaders(req, f.endpoints.Auth+"/email-verification", token); err != nil {
		return err
	}
	resp, body, err := f.send(req)
	if err != nil {
		return fmt.Errorf("send email code: %w", err)
	}
	return requireSuccess(resp, body)
}
