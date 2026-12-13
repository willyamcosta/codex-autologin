package main

import (
	"encoding/json"
	"errors"
)

type envelope struct {
	OK     bool            `json:"ok"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  *envelopeError  `json:"error,omitempty"`
}

type envelopeError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func okEnvelope(result any) []byte {
	raw, err := json.Marshal(result)
	if err != nil {
		return errorEnvelope("encode_failed", err.Error())
	}
	encoded, _ := json.Marshal(envelope{OK: true, Result: raw})
	return encoded
}

func errorEnvelope(code, message string) []byte {
	encoded, _ := json.Marshal(envelope{OK: false, Error: &envelopeError{Code: code, Message: message}})
	return encoded
}

func decodeEnvelope(raw []byte) (json.RawMessage, error) {
	var decoded envelope
	if err := json.Unmarshal(raw, &decoded); err != nil {
		return nil, err
	}
	if !decoded.OK {
		if decoded.Error != nil {
			return nil, errors.New(decoded.Error.Message)
		}
		return nil, errors.New("host callback failed")
	}
	return decoded.Result, nil
}
