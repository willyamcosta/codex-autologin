package session

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

type accountCredentials struct {
	Email      string `json:"email"`
	Password   string `json:"password,omitempty"`
	TOTPSecret string `json:"totp_secret,omitempty"`
}

type credentialsPayload struct {
	Accounts map[string]accountCredentials `json:"accounts"`
}

func (s *Store) credentialsPath() string {
	return filepath.Join(filepath.Dir(s.path), "credentials.json")
}

func (s *Store) readCredentials() (credentialsPayload, error) {
	var saved credentialsPayload
	raw, err := os.ReadFile(s.credentialsPath())
	if errors.Is(err, os.ErrNotExist) {
		return saved, nil
	}
	if err != nil {
		return saved, fmt.Errorf("read credentials: %w", err)
	}
	if err := json.Unmarshal(raw, &saved); err != nil {
		return saved, fmt.Errorf("decode credentials: %w", err)
	}
	return saved, nil
}

func (s *Store) mergeCredentials(accounts map[string]Session) error {
	saved, err := s.readCredentials()
	if err != nil {
		return err
	}
	for email, credentials := range saved.Accounts {
		account := accounts[email]
		account.Email = email
		if credentials.Password != "" {
			account.Password = credentials.Password
		}
		if credentials.TOTPSecret != "" {
			account.TOTPSecret = credentials.TOTPSecret
		}
		accounts[email] = account
	}
	return nil
}

func (s *Store) writeCredentials(accounts map[string]Session) error {
	saved := credentialsPayload{Accounts: make(map[string]accountCredentials)}
	for email, account := range accounts {
		if account.Password != "" || account.TOTPSecret != "" {
			saved.Accounts[email] = accountCredentials{Email: email, Password: account.Password, TOTPSecret: account.TOTPSecret}
		}
	}
	if len(saved.Accounts) == 0 {
		if _, err := os.Stat(s.credentialsPath()); errors.Is(err, os.ErrNotExist) {
			return nil
		}
	}
	return writeJSON(s.credentialsPath(), saved)
}

func sessionCookiesOnly(accounts map[string]Session) dataPayload {
	clean := dataPayload{Accounts: make(map[string]Session, len(accounts))}
	for email, account := range accounts {
		account.Password, account.TOTPSecret = "", ""
		clean.Accounts[email] = account
	}
	return clean
}
