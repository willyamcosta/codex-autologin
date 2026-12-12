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
	input, err := req.PromptTOTP(challenge.Destination)
	if err != nil {
		return auth.Outcome{}, err
	}
	response, err := parseTwoFactorInput(input)
	if err != nil {
		return auth.Outcome{}, err
	}
	return flow.Resume(ctx, response)
}

func parseTwoFactorInput(input string) (auth.ChallengeResponse, error) {
	input = strings.TrimSpace(input)
	if input == "" {
		return auth.ChallengeResponse{}, fmt.Errorf("2FA code or secret is required")
	}
	if len(input) >= 6 && len(input) <= 8 && strings.Trim(input, "0123456789") == "" {
		return auth.ChallengeResponse{Code: input}, nil
	}
	if _, err := auth.ParseTOTP(input); err != nil {
		return auth.ChallengeResponse{}, fmt.Errorf("enter a valid 2FA code, secret, or otpauth link")
	}
	return auth.ChallengeResponse{TOTPSecret: input}, nil
}
