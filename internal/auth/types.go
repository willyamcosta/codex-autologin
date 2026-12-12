package auth

import (
	"errors"
	"time"
)

type ChallengeKind string

const (
	ChallengeEmail         ChallengeKind = "email"
	ChallengePassword      ChallengeKind = "password"
	ChallengePasswordReset ChallengeKind = "password_reset"
	ChallengeEmailOTP      ChallengeKind = "email_otp"
	ChallengeTOTP          ChallengeKind = "totp"
	ChallengePhone         ChallengeKind = "phone"
	ChallengePhoneOTP      ChallengeKind = "phone_otp"
	ChallengeUnsupported   ChallengeKind = "unsupported"
)

type ChallengeInput string

const (
	InputEmail        ChallengeInput = "email"
	InputPassword     ChallengeInput = "password"
	InputCode         ChallengeInput = "code"
	InputTOTPSecret   ChallengeInput = "totp_secret"
	InputResend       ChallengeInput = "resend"
	InputPhone        ChallengeInput = "phone"
	InputPhoneChannel ChallengeInput = "phone_channel"
	InputChangePhone  ChallengeInput = "change_phone"
)

type Credentials struct {
	Email       string
	Password    string
	TOTPSecret  string
	Code        string
	Workspace   string
	AddPassword bool
}

type Challenge struct {
	Kind           ChallengeKind
	AcceptedInputs []ChallengeInput
	Destination    string
	Phone          *PhoneChallenge
}

type ChallengeResponse struct {
	Email        string
	Password     string
	Code         string
	TOTPSecret   string
	Resend       bool
	PhoneNumber  string
	PhoneCountry string
	PhoneChannel PhoneChannel
	ChangePhone  bool
}

type Session struct {
	CookieHeader     string
	AuthCookieHeader string
	AccessToken      string
	SessionToken     string
	Expires          string
}

type Outcome struct {
	Session     *Session
	Challenge   *Challenge
	CallbackURL string
	Code        string
	State       string
	Email       string
}

func (o Outcome) Completed() bool {
	return o.CallbackURL != "" || o.Session != nil
}

type ChallengeRequiredError struct {
	Challenge Challenge
}

func (e *ChallengeRequiredError) Error() string {
	return "chatgpt login requires " + string(e.Challenge.Kind) + " input at " + e.Challenge.Destination
}

var (
	ErrFlowBusy    = errors.New("chatgpt login flow is busy")
	ErrFlowExpired = errors.New("chatgpt login flow expired")
)

const flowLifetime = 10 * time.Minute

type endpointSet struct {
	Chat     string
	Auth     string
	Sentinel string
}

var productionEndpoints = endpointSet{
	Chat:     "https://chatgpt.com",
	Auth:     "https://auth.openai.com",
	Sentinel: "https://sentinel.openai.com",
}

type loginSentinelRequest struct {
	Flow string `json:"flow"`
	ID   string `json:"id"`
	P    string `json:"p"`
}

type loginSentinelResponse struct {
	Token       string              `json:"token"`
	ProofOfWork loginProofChallenge `json:"proofofwork"`
	Turnstile   *loginTurnstile     `json:"turnstile"`
}

type loginProofChallenge struct {
	Required   bool   `json:"required"`
	Seed       string `json:"seed"`
	Difficulty string `json:"difficulty"`
}

type loginTurnstile struct {
	Required bool   `json:"required"`
	DX       string `json:"dx"`
}

type sentinelTokenEnvelope struct {
	C    string  `json:"c"`
	Flow string  `json:"flow"`
	ID   string  `json:"id"`
	P    string  `json:"p"`
	T    *string `json:"t"`
}

type passwordRequest struct {
	Password string `json:"password"`
}

type authorizeUsername struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
}

type authorizeContinueRequest struct {
	Username authorizeUsername `json:"username"`
}

type passwordResponse struct {
	ContinueURL string `json:"continue_url"`
	Method      string `json:"method"`
}

type mfaVerifyRequest struct {
	ID   string `json:"id"`
	Type string `json:"type"`
	Code string `json:"code"`
}

type emailOTPRequest struct {
	Code string `json:"code"`
}

type emailOTPResponse struct {
	ContinueURL string `json:"continue_url"`
}
