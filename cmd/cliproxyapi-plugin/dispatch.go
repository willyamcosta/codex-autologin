package main

import (
	"encoding/json"
)

const (
	pluginName    = "codex-autologin"
	pluginVersion = "0.1.0"
	schemaVersion = 6
)

type lifecycleRequest struct {
	ConfigYAML []byte `json:"config_yaml"`
}

type configField struct {
	Name        string `json:"Name"`
	Type        string `json:"Type"`
	Description string `json:"Description"`
}

type pluginMetadata struct {
	Name             string        `json:"Name"`
	Version          string        `json:"Version"`
	Author           string        `json:"Author"`
	GitHubRepository string        `json:"GitHubRepository"`
	ConfigFields     []configField `json:"ConfigFields"`
}

type registration struct {
	SchemaVersion uint32          `json:"schema_version"`
	Metadata      pluginMetadata  `json:"metadata"`
	Capabilities  map[string]bool `json:"capabilities"`
}

type managementRoute struct {
	Method      string `json:"Method"`
	Path        string `json:"Path"`
	Menu        string `json:"Menu,omitempty"`
	Description string `json:"Description,omitempty"`
}

type managementRegistration struct {
	Routes    []managementRoute `json:"routes"`
	Resources []managementRoute `json:"resources"`
}

func dispatchPluginMethod(method string, payload []byte) []byte {
	switch method {
	case "plugin.register", "plugin.reconfigure":
		return registerPlugin(payload)
	case "plugin.shutdown", "plugin.quiesce":
		automaticRecovery.stop()
		challenges.stopAll()
		return okEnvelope(struct{}{})
	case "management.register":
		return okEnvelope(managementRegistration{Routes: apiRouteList()})
	case "management.handle":
		return handleManagement(payload)
	default:
		return errorEnvelope("unknown_method", "unknown method: "+method)
	}
}

func registerPlugin(payload []byte) []byte {
	var request lifecycleRequest
	if len(payload) > 0 {
		if err := json.Unmarshal(payload, &request); err != nil {
			return errorEnvelope("invalid_request", err.Error())
		}
	}
	if err := applyConfigYAML(request.ConfigYAML); err != nil {
		return errorEnvelope("invalid_config", err.Error())
	}
	automaticRecovery.start()
	return okEnvelope(registration{SchemaVersion: schemaVersion, Metadata: pluginMetadata{
		Name: pluginName, Version: pluginVersion, Author: "codex-autologin",
		GitHubRepository: "https://github.com/willyamcosta/codex-autologin",
		ConfigFields: []configField{
			{Name: "executable", Type: "string", Description: "codex-autologin executable (default: codex-autologin on PATH)."},
			{Name: "session-file", Type: "string", Description: "Saved account store (default: the helper's sessions.json for this OS user)."},
			{Name: "proxy-url", Type: "string", Description: "HTTP/HTTPS proxy for OpenAI login and token exchange."},
		},
	}, Capabilities: map[string]bool{"management_api": true}})
}
