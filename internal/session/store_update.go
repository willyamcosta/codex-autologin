package session

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/gofrs/flock"
)

func (s *Store) updateAccounts(update func(map[string]Session)) error {
	lock, err := s.lockAccounts()
	if err != nil {
		return err
	}
	defer func() { _ = lock.Close() }()
	accounts, err := s.readData()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	update(accounts.Accounts)
	if errors.Is(err, os.ErrNotExist) && len(accounts.Accounts) == 0 {
		return nil
	}
	return s.writeData(accounts)
}

func (s *Store) lockAccounts() (*flock.Flock, error) {
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return nil, fmt.Errorf("create sessions directory: %w", err)
	}
	lock := flock.New(s.path + ".lock")
	if err := lock.Lock(); err != nil {
		_ = lock.Close()
		return nil, fmt.Errorf("lock session store: %w", err)
	}
	return lock, nil
}

func preserveAccountSecrets(account, existing Session) Session {
	account.KnownWorkspaces = existing.KnownWorkspaces
	account.WorkspaceDetails = existing.WorkspaceDetails
	if account.Password == "" {
		account.Password = existing.Password
	}
	if account.TOTPSecret == "" {
		account.TOTPSecret = existing.TOTPSecret
	}
	return account
}
