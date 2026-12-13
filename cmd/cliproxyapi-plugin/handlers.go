package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
)

type challengeStartRequest struct {
	Action          string `json:"action"`
	Email           string `json:"email"`
	Enable2FA       bool   `json:"enable_2fa"`
	AddPassword     bool   `json:"add_password"`
	Workspace       string `json:"workspace"`
	NoCache         bool   `json:"no_cache"`
	FreshSession    bool   `json:"fresh_session"`
	TargetAuthIndex string `json:"target_auth_index"`
}

type challengeAnswerRequest struct {
	PromptID int    `json:"prompt_id"`
	Value    string `json:"value"`
}

func handleListAccounts(managementRequest) managementResponse {
	accounts, err := listAccounts()
	if err != nil {
		return errorResponse(http.StatusInternalServerError, "could not read saved accounts")
	}
	return jsonResponse(http.StatusOK, map[string]any{"accounts": accounts})
}

func handleDeleteAccount(request managementRequest) managementResponse {
	email := strings.TrimSpace(request.Query.Get("email"))
	if !validEmail(email) {
		return errorResponse(http.StatusBadRequest, "valid email is required")
	}
	if err := deleteAccount(email); err != nil {
		return errorResponse(http.StatusInternalServerError, "could not delete account")
	}
	return jsonResponse(http.StatusOK, map[string]string{"deleted": email})
}

func handleAccountStatus(request managementRequest) managementResponse {
	email := strings.TrimSpace(request.Query.Get("email"))
	if !validEmail(email) {
		return errorResponse(http.StatusBadRequest, "valid email is required")
	}
	status, err := accountStatus(email)
	if err != nil {
		return errorResponse(http.StatusBadGateway, "could not check saved account session")
	}
	return jsonResponse(http.StatusOK, status)
}

func handleAccountWorkspaces(request managementRequest) managementResponse {
	email := strings.TrimSpace(request.Query.Get("email"))
	if !validEmail(email) {
		return errorResponse(http.StatusBadRequest, "valid email is required")
	}
	workspaces, cached, err := accountWorkspacesWithSource(email)
	if err != nil {
		return errorResponse(http.StatusBadGateway, "could not discover account workspaces")
	}
	return jsonResponse(http.StatusOK, map[string]any{"workspaces": workspaces, "cached": cached})
}

func handleAccountTOTP(request managementRequest) managementResponse {
	return helperJSONResponse("2fa", request.Query.Get("email"))
}

func helperJSONResponse(subcommand, email string) managementResponse {
	email = strings.TrimSpace(email)
	if !validEmail(email) {
		return errorResponse(http.StatusBadRequest, "valid email is required")
	}
	var result map[string]any
	if err := runHelperJSON(subcommand, email, &result); err != nil {
		if errors.Is(err, errHelperMissing) {
			return errorResponse(http.StatusServiceUnavailable, err.Error())
		}
		return errorResponse(http.StatusBadGateway, "codex-autologin "+subcommand+" failed")
	}
	return jsonResponse(http.StatusOK, result)
}

func handleStartChallenge(request managementRequest) managementResponse {
	var start challengeStartRequest
	if json.Unmarshal(request.Body, &start) != nil {
		return errorResponse(http.StatusBadRequest, "invalid request body")
	}
	spec, err := challengeSpecFor(start)
	if err != nil {
		return errorResponse(http.StatusBadRequest, err.Error())
	}
	session, err := challenges.start(spec)
	if err != nil {
		if errors.Is(err, errChallengeCapacity) {
			return errorResponse(http.StatusTooManyRequests, "Too many sign-ins in progress. Finish or cancel a pending verification, then try again.")
		}
		return errorResponse(http.StatusServiceUnavailable, "could not start codex-autologin")
	}
	automaticRecovery.track(start.TargetAuthIndex, session)
	if start.TargetAuthIndex == "" && start.Action == "status" {
		automaticRecovery.trackAccount(start.Email, session)
	}
	if start.TargetAuthIndex == "" && start.Action == "login" {
		automaticRecovery.trackWorkspace(start.Email, session)
	}
	return jsonResponse(http.StatusAccepted, session.snapshot())
}

func handleAccountRecovery(_ managementRequest) managementResponse {
	return jsonResponse(http.StatusOK, map[string]any{
		"credentials": automaticRecovery.snapshots(), "accounts": automaticRecovery.accountSnapshots(),
	})
}

func handleGetChallenge(request managementRequest) managementResponse {
	session := challenges.get(request.Query.Get("id"))
	if session == nil {
		return errorResponse(http.StatusNotFound, "challenge not found")
	}
	return jsonResponse(http.StatusOK, session.snapshot())
}

func handleAnswerChallenge(request managementRequest) managementResponse {
	session := challenges.get(request.Query.Get("id"))
	if session == nil {
		return errorResponse(http.StatusNotFound, "challenge not found")
	}
	var answer challengeAnswerRequest
	if json.Unmarshal(request.Body, &answer) != nil || answer.PromptID < 1 {
		return errorResponse(http.StatusBadRequest, "invalid challenge response")
	}
	if err := session.submit(answer.PromptID, answer.Value); err != nil {
		return errorResponse(http.StatusConflict, err.Error())
	}
	return jsonResponse(http.StatusAccepted, session.snapshot())
}

func handleCancelChallenge(request managementRequest) managementResponse {
	session := challenges.get(request.Query.Get("id"))
	if session == nil {
		return errorResponse(http.StatusNotFound, "challenge not found")
	}
	session.stop()
	return jsonResponse(http.StatusOK, session.snapshot())
}
