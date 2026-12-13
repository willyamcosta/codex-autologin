package main

import (
	"errors"
	"strings"
)

func challengeSpecFor(request challengeStartRequest) (challengeSpec, error) {
	request.Email = strings.TrimSpace(request.Email)
	request.Workspace = strings.TrimSpace(request.Workspace)
	request.TargetAuthIndex = strings.TrimSpace(request.TargetAuthIndex)
	if !validEmail(request.Email) {
		return challengeSpec{}, errors.New("valid email is required")
	}
	if len(request.Workspace) > 256 || containsControl(request.Workspace) {
		return challengeSpec{}, errors.New("invalid workspace")
	}
	if request.NoCache && request.FreshSession {
		return challengeSpec{}, errors.New("choose only one cache mode")
	}
	if len(request.TargetAuthIndex) > 256 || containsControl(request.TargetAuthIndex) {
		return challengeSpec{}, errors.New("invalid target credential index")
	}
	global := loadConfig().helperGlobalArgs()
	switch request.Action {
	case "add":
		return challengeSpec{action: "add", email: request.Email, args: addArgs(global, request)}, nil
	case "status":
		args := append(global, "status", request.Email)
		return challengeSpec{action: "status", email: request.Email, args: args}, nil
	case "login":
		return loginSpec(global, request)
	default:
		return challengeSpec{}, errors.New("action must be add, status, or login")
	}
}

func addArgs(global []string, request challengeStartRequest) []string {
	args := append(global, "add")
	if request.Enable2FA {
		args = append(args, "--enable-2fa")
	}
	if request.AddPassword {
		args = append(args, "--add-password")
	}
	return append(args, request.Email)
}

// loginSpec logs a saved account in to Codex and stores the result as a CLIProxyAPI credential.
func loginSpec(global []string, request challengeStartRequest) (challengeSpec, error) {
	authorization, err := newCodexAuthorization()
	if err != nil {
		return challengeSpec{}, err
	}
	args := append(global, "--raw", "--email", request.Email)
	if request.Workspace != "" {
		args = append(args, "--workspace", request.Workspace)
	}
	if request.NoCache {
		args = append(args, "--no-cache")
	}
	if request.FreshSession {
		args = append(args, "--fresh-session")
	}
	args = append(args, authorization.url)
	onSuccess := func(output string) (string, error) {
		code, err := authorization.authorizationCode(output)
		if err != nil {
			return "", challengeStageError{code: "oauth_callback_failed", cause: err}
		}
		tokens, err := authorization.exchange(code)
		if err != nil {
			return "", challengeStageError{code: "token_exchange_failed", cause: err}
		}
		credential, err := saveCodexCredentialForTarget(tokens, request.Email, request.Workspace, request.TargetAuthIndex)
		if err != nil {
			if errors.Is(err, errSignedInAccountMismatch) {
				return "", challengeStageError{code: "account_mismatch", cause: err}
			}
			if errors.Is(err, errCredentialTargetMismatch) {
				return "", challengeStageError{code: "credential_target_mismatch", cause: err}
			}
			return "", challengeStageError{code: "credential_save_failed", cause: err}
		}
		return credential, nil
	}
	return challengeSpec{action: "login", email: request.Email, workspace: request.Workspace,
		targetIndex: request.TargetAuthIndex, args: args, onSuccess: onSuccess}, nil
}
