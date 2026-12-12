package main

import "errors"

func promptTwoFactorCode(string) (string, error) {
	code, ok := readTerminalInput("2FA code: ")
	if !ok || code == "" {
		return "", errors.New("2FA code is required")
	}
	return code, nil
}
