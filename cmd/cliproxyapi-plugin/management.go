package main

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
)

const apiPrefix = "/v8/management/codex-autologin/"

type managementRequest struct {
	Method string     `json:"Method"`
	Path   string     `json:"Path"`
	Query  url.Values `json:"Query"`
	Body   []byte     `json:"Body"`
}

type managementResponse struct {
	StatusCode int         `json:"StatusCode"`
	Headers    http.Header `json:"Headers"`
	Body       []byte      `json:"Body"`
}

type routeHandler func(managementRequest) managementResponse

var apiRoutes = map[string]routeHandler{
	"GET accounts":              handleListAccounts,
	"DELETE accounts":           handleDeleteAccount,
	"GET accounts/status":       handleAccountStatus,
	"GET accounts/workspaces":   handleAccountWorkspaces,
	"GET accounts/2fa":          handleAccountTOTP,
	"GET accounts/recovery":     handleAccountRecovery,
	"POST challenges":           handleStartChallenge,
	"GET challenges":            handleGetChallenge,
	"POST challenges/responses": handleAnswerChallenge,
	"DELETE challenges":         handleCancelChallenge,
}

func apiRouteList() []managementRoute {
	routes := make([]managementRoute, 0, len(apiRoutes))
	for key := range apiRoutes {
		method, path, _ := strings.Cut(key, " ")
		routes = append(routes, managementRoute{Method: method, Path: apiPrefix + path})
	}
	return routes
}

func handleManagement(payload []byte) []byte {
	var request managementRequest
	if err := json.Unmarshal(payload, &request); err != nil {
		return errorEnvelope("invalid_request", err.Error())
	}
	handler, ok := apiRoutes[request.Method+" "+strings.TrimPrefix(request.Path, apiPrefix)]
	if !ok {
		return okEnvelope(jsonResponse(http.StatusNotFound, map[string]string{"error": "not found"}))
	}
	return okEnvelope(handler(request))
}

func jsonResponse(status int, value any) managementResponse {
	body, err := json.Marshal(value)
	if err != nil {
		status, body = http.StatusInternalServerError, []byte(`{"error":"encode failed"}`)
	}
	return managementResponse{StatusCode: status, Body: body, Headers: http.Header{
		"Content-Type":  {"application/json"},
		"Cache-Control": {"no-store"},
	}}
}

func errorResponse(status int, message string) managementResponse {
	return jsonResponse(status, map[string]string{"error": message})
}
