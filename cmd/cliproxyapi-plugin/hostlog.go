package main

type hostLogRequest struct {
	Level   string            `json:"level"`
	Message string            `json:"message"`
	Fields  map[string]string `json:"fields,omitempty"`
}

// logWarning reports a failure through CLIProxyAPI's logger; messages must not carry secrets.
func logWarning(message string, fields map[string]string) {
	_, _ = callHost("host.log", hostLogRequest{Level: "warn", Message: message, Fields: fields})
}
