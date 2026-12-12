package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/term"
)

func promptTwoFactorInput(string) (string, error) {
	input, ok := readTwoFactorInput("2FA code or secret: ")
	if !ok || input == "" {
		return "", errors.New("2FA code or secret is required")
	}
	return input, nil
}

func readTwoFactorInput(prompt string) (string, bool) {
	if term.IsTerminal(int(os.Stdin.Fd())) {
		return readHiddenTwoFactorInput(os.Stdin, os.Stderr, prompt)
	}
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return scanPrompt(os.Stdin, os.Stderr, prompt)
	}
	defer func() { _ = tty.Close() }()
	return readHiddenTwoFactorInput(tty, tty, prompt)
}

func readHiddenTwoFactorInput(input *os.File, output io.Writer, prompt string) (string, bool) {
	_, _ = fmt.Fprint(output, prompt)
	value, err := term.ReadPassword(int(input.Fd()))
	_, _ = fmt.Fprintln(output)
	return strings.TrimSpace(string(value)), err == nil
}
