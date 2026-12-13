package bridge

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"codex-autologin/internal/auth"
	"codex-autologin/internal/sentinel"
	"codex-autologin/internal/session"
)

const DefaultUserAgent = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36"

type AuthResult struct {
	CallbackURL string `json:"callback_url"`
	Code        string `json:"code"`
	State       string `json:"state"`
	Email       string `json:"email,omitempty"`
}

type Request struct {
	AuthURL        string
	Credentials    auth.Credentials
	Store          *session.Store
	NoCache        bool
	FreshSession   bool
	Transport      http.RoundTripper
	PromptEmailOT  func(destination string) (string, error)
	PromptPassword func(destination string) (string, error)
	PromptTOTP     func(destination string) (string, error)
	PromptPhone    func(*auth.Challenge) (auth.ChallengeResponse, error)
}

func Execute(ctx context.Context, req Request) (*AuthResult, error) {
	_, err := ParseOAuthURL(req.AuthURL)
	if err != nil {
		return nil, err
	}
	transport := req.Transport
	if transport == nil {
		transport = http.DefaultTransport
	}
	env := sentinel.DefaultEnvironment("https://auth.openai.com", DefaultUserAgent)
	client := auth.NewClientWithTransport(transport, env)

	if !req.NoCache && !req.FreshSession && req.Store != nil {
		cached, found, err := req.Store.Load(req.Credentials.Email)
		if err != nil {
			return nil, fmt.Errorf("load saved session: %w", err)
		}
		if found {
			_ = client.PopulateCookies("https://auth.openai.com", cached.AuthCookieHeader)
			_ = client.PopulateCookies("https://chatgpt.com", cached.CookieHeader)
		}
	}

	flow, outcome, err := client.Start(ctx, req.AuthURL, req.Credentials)
	if err != nil {
		return nil, fmt.Errorf("login failed: %w", err)
	}

	for !outcome.Completed() {
		outcome, err = resumeNextChallenge(ctx, flow, outcome.Challenge, &req)
		if err != nil {
			return nil, err
		}
	}

	email := req.Credentials.Email
	if email == "" && outcome.Email != "" {
		email = outcome.Email
	}
	if !req.NoCache && req.Store != nil && outcome.Session != nil && email != "" {
		password := ""
		if flow.UsedPassword() {
			password = flow.Credentials().Password
		}
		err := req.Store.Save(session.Session{
			Email:            email,
			Password:         password,
			TOTPSecret:       flow.Credentials().TOTPSecret,
			CookieHeader:     outcome.Session.CookieHeader,
			AuthCookieHeader: outcome.Session.AuthCookieHeader,
			AccessToken:      outcome.Session.AccessToken,
			SessionToken:     outcome.Session.SessionToken,
		})
		if err != nil {
			return nil, fmt.Errorf("save session: %w", err)
		}
	}

	return &AuthResult{
		CallbackURL: outcome.CallbackURL,
		Code:        outcome.Code,
		State:       outcome.State,
		Email:       email,
	}, nil
}

func resumeNextChallenge(ctx context.Context, flow auth.ResumableFlow, chal *auth.Challenge, req *Request) (auth.Outcome, error) {
	creds := req.Credentials
	switch chal.Kind {
	case auth.ChallengeEmail:
		if creds.Email == "" {
			return auth.Outcome{}, fmt.Errorf("email required: %s", chal.Destination)
		}
		return flow.Resume(ctx, auth.ChallengeResponse{Email: creds.Email})
	case auth.ChallengePassword:
		return resumePasswordChallenge(ctx, flow, chal, req)
	case auth.ChallengePasswordReset:
		if !creds.AddPassword {
			return auth.Outcome{}, errors.New("password reset requires explicit consent")
		}
		if creds.Password == "" {
			return auth.Outcome{}, fmt.Errorf("new password required: %s", chal.Destination)
		}
		return flow.Resume(ctx, auth.ChallengeResponse{Password: creds.Password})
	case auth.ChallengeTOTP:
		return resumeTwoFactorChallenge(ctx, flow, chal, req)
	case auth.ChallengePhone, auth.ChallengePhoneOTP:
		if req.PromptPhone == nil {
			return auth.Outcome{}, errors.New("OpenAI requires phone verification to complete login")
		}
		response, err := req.PromptPhone(chal)
		if err != nil {
			return auth.Outcome{}, err
		}
		return flow.Resume(ctx, response)
	case auth.ChallengeEmailOTP:
		code := creds.Code
		if code == "" && req.PromptEmailOT != nil {
			var err error
			code, err = req.PromptEmailOT(chal.Destination)
			if err != nil {
				return auth.Outcome{}, err
			}
			req.Credentials.Code = ""
		}
		if code == "" {
			return auth.Outcome{}, fmt.Errorf("email otp required: %s", chal.Destination)
		}
		return flow.Resume(ctx, auth.ChallengeResponse{Code: code})
	default:
		return auth.Outcome{}, fmt.Errorf("unsupported challenge: %s", chal.Kind)
	}
}

func resumePasswordChallenge(ctx context.Context, flow auth.ResumableFlow, challenge *auth.Challenge, req *Request) (auth.Outcome, error) {
	if req.Credentials.Password == "" && req.PromptPassword != nil {
		password, err := req.PromptPassword(challenge.Destination)
		if err != nil {
			return auth.Outcome{}, err
		}
		req.Credentials.Password = password
	}
	if req.Credentials.Password == "" {
		return auth.Outcome{}, fmt.Errorf("password required: %s", challenge.Destination)
	}
	return flow.Resume(ctx, auth.ChallengeResponse{Password: req.Credentials.Password})
}
