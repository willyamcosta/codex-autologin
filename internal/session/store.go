package session

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

var ErrMultipleAccounts = errors.New("multiple accounts stored; specify account email")

type Session struct {
	Email            string             `json:"email"`
	Password         string             `json:"password,omitempty"`
	TOTPSecret       string             `json:"totp_secret,omitempty"`
	CookieHeader     string             `json:"cookie_header,omitempty"`
	AuthCookieHeader string             `json:"auth_cookie_header,omitempty"`
	CookieVersion    int                `json:"cookie_version,omitempty"`
	AccessToken      string             `json:"access_token,omitempty"`
	SessionToken     string             `json:"session_token,omitempty"`
	ExpiresAt        time.Time          `json:"expires_at,omitempty"`
	UpdatedAt        time.Time          `json:"updated_at"`
	KnownWorkspaces  []string           `json:"known_workspaces,omitempty"`
	WorkspaceDetails []WorkspaceDetails `json:"workspace_details,omitempty"`
}

type WorkspaceDetails struct {
	ID       string `json:"id"`
	Kind     string `json:"kind"`
	Name     string `json:"name,omitempty"`
	PlanType string `json:"plan_type,omitempty"`
}

type dataPayload struct {
	Accounts map[string]Session `json:"accounts"`
}

type Store struct {
	path string
}

func NewStore(path string) *Store {
	return &Store{path: path}
}

func DefaultPath() (string, error) {
	configDir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("resolve user config directory: %w", err)
	}
	return filepath.Join(configDir, "codex-autologin", "sessions.json"), nil
}

func (s *Store) Load(email string) (Session, bool, error) {
	data, err := s.readData()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Session{}, false, nil
		}
		return Session{}, false, err
	}
	target := strings.ToLower(strings.TrimSpace(email))
	if target == "" {
		return s.resolveSingleSession(data.Accounts)
	}
	sess, found := data.Accounts[target]
	return sess, found, nil
}

func (s *Store) resolveSingleSession(accounts map[string]Session) (Session, bool, error) {
	switch len(accounts) {
	case 0:
		return Session{}, false, nil
	case 1:
		for _, sess := range accounts {
			return sess, true, nil
		}
		return Session{}, false, nil
	default:
		return Session{}, false, ErrMultipleAccounts
	}
}

func (s *Store) Save(sess Session) error {
	normalized := strings.ToLower(strings.TrimSpace(sess.Email))
	if normalized == "" {
		return errors.New("cannot save session without email")
	}
	return s.updateAccounts(func(accounts map[string]Session) {
		sess = preserveAccountSecrets(sess, accounts[normalized])
		sess.Email = normalized
		sess.CookieVersion = cookieOriginsVersion
		sess.UpdatedAt = time.Now().UTC()
		accounts[normalized] = sess
	})
}

func (s *Store) SaveAccount(email, password, totpSecret string) error {
	normalized := strings.ToLower(strings.TrimSpace(email))
	if normalized == "" {
		return errors.New("cannot save account without email")
	}
	return s.updateAccounts(func(accounts map[string]Session) {
		account := accounts[normalized]
		account.Email = normalized
		account.Password = password
		account.TOTPSecret = totpSecret
		account.UpdatedAt = time.Now().UTC()
		accounts[normalized] = account
	})
}

func (s *Store) MarkWorkspaceSeen(email, workspace string) error {
	normalized := strings.ToLower(strings.TrimSpace(email))
	if normalized == "" || workspace == "" {
		return errors.New("account and workspace are required")
	}
	return s.updateAccounts(func(accounts map[string]Session) {
		account, found := accounts[normalized]
		if !found {
			return
		}
		for _, known := range account.KnownWorkspaces {
			if known == workspace {
				return
			}
		}
		account.KnownWorkspaces = append(account.KnownWorkspaces, workspace)
		accounts[normalized] = account
	})
}

func (s *Store) SaveWorkspaceDetails(email string, details []WorkspaceDetails) error {
	normalized := strings.ToLower(strings.TrimSpace(email))
	if normalized == "" {
		return errors.New("account email is required")
	}
	return s.updateAccounts(func(accounts map[string]Session) {
		account, found := accounts[normalized]
		if !found {
			return
		}
		account.WorkspaceDetails = append([]WorkspaceDetails(nil), details...)
		accounts[normalized] = account
	})
}

func (s *Store) List() ([]Session, error) {
	data, err := s.readData()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	result := make([]Session, 0, len(data.Accounts))
	for _, item := range data.Accounts {
		result = append(result, item)
	}
	sort.Slice(result, func(i, j int) bool {
		return result[i].Email < result[j].Email
	})
	return result, nil
}

func (s *Store) Delete(email string) error {
	target := strings.ToLower(strings.TrimSpace(email))
	if target == "" {
		return errors.New("email required to delete session")
	}
	return s.updateAccounts(func(accounts map[string]Session) {
		delete(accounts, target)
	})
}

func (s *Store) readData() (dataPayload, error) {
	raw, err := os.ReadFile(s.path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return dataPayload{Accounts: make(map[string]Session)}, err
	}
	var data dataPayload
	if err == nil {
		if err := json.Unmarshal(raw, &data); err != nil {
			return dataPayload{}, fmt.Errorf("decode sessions from %s: %w", s.path, err)
		}
	}
	if data.Accounts == nil {
		data.Accounts = make(map[string]Session)
	}
	discardLegacyCookies(data.Accounts)
	if err := s.mergeCredentials(data.Accounts); err != nil {
		return dataPayload{}, err
	}
	return data, nil
}

func (s *Store) writeData(data dataPayload) error {
	if err := s.writeCredentials(data.Accounts); err != nil {
		return err
	}
	return writeJSON(s.path, sessionCookiesOnly(data.Accounts))
}

func writeJSON(path string, value any) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create sessions directory %s: %w", dir, err)
	}
	encoded, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return fmt.Errorf("encode session data: %w", err)
	}
	tmp, err := os.CreateTemp(dir, "sessions-*.tmp")
	if err != nil {
		return fmt.Errorf("create temporary session file: %w", err)
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if _, err := tmp.Write(encoded); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temporary session file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temporary session file: %w", err)
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		return fmt.Errorf("set session file permissions: %w", err)
	}
	return os.Rename(tmpName, path)
}
