package bridge

import (
	"context"
	"fmt"
	"strings"

	"codex-autologin/internal/auth"
)

func resumeTwoFactorChallenge(ctx context.Context, flow auth.ResumableFlow, challenge *auth.Challenge, req *Request) (auth.Outcome, error) {
	creds := req.Credentials
	if creds.TOTPSecret != "" || creds.Code != "" {
		return flow.Resume(ctx, auth.ChallengeResponse{TOTPSecret: creds.TOTPSecret, Code: creds.Code})
	}
	if req.PromptTOTP == nil {
		return auth.Outcome{}, fmt.Errorf("2FA code required: %s", challenge.Destination)
	}
	code, err := req.PromptTOTP(challenge.Destination)
	if err != nil {
		return auth.Outcome{}, err
	}
	if strings.TrimSpace(code) == "" {
		return auth.Outcome{}, fmt.Errorf("2FA code is required")
	}
	return flow.Resume(ctx, auth.ChallengeResponse{Code: strings.TrimSpace(code)})
}
