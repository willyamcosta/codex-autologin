package session

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestLoginCredentialsPersistSeparatelyFromSession(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sessions.json")
	store := NewStore(path)
	account := Session{Email: "account@example.test", Password: "accepted-password", TOTPSecret: "accepted-secret", CookieHeader: "session=cookie"}
	if err := store.Save(account); err != nil {
		t.Fatal(err)
	}
	assertNoSessionCredentials(t, path)
	loaded, found, err := NewStore(path).Load(account.Email)
	if err != nil || !found || loaded.Password != account.Password || loaded.TOTPSecret != account.TOTPSecret {
		t.Fatal("new store cannot reuse the saved credentials")
	}
	info, err := os.Stat(filepath.Join(dir, "credentials.json"))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatal("credentials file is missing or has incorrect permissions")
	}
}

func TestCredentialsOnlyAccountsRemainAvailable(t *testing.T) {
	dir := t.TempDir()
	raw := `{"accounts":{"account@example.test":{"email":"account@example.test","password":"saved-password","totp_secret":"saved-secret"}}}`
	if err := os.WriteFile(filepath.Join(dir, "credentials.json"), []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	store := NewStore(filepath.Join(dir, "sessions.json"))
	loaded, found, err := store.Load("")
	if err != nil || !found || loaded.Password != "saved-password" || loaded.TOTPSecret != "saved-secret" {
		t.Fatal("credentials-only account cannot be selected or reused")
	}
	if err := store.Delete(loaded.Email); err != nil {
		t.Fatal(err)
	}
	_, found, err = store.Load(loaded.Email)
	if err != nil || found {
		t.Fatal("deleted account remains available")
	}
}

func TestLegacyCredentialsMigrateWithoutOverwritingNewerSecrets(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sessions.json")
	legacy := `{"accounts":{"account@example.test":{"email":"account@example.test","password":"old-password","totp_secret":"saved-secret","cookie_version":1,"cookie_header":"session=old"}}}`
	current := `{"accounts":{"account@example.test":{"email":"account@example.test","password":"new-password"}}}`
	for name, contents := range map[string]string{"sessions.json": legacy, "credentials.json": current} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	store := NewStore(path)
	if err := store.Save(Session{Email: "account@example.test", CookieHeader: "session=new"}); err != nil {
		t.Fatal(err)
	}
	loaded, found, err := store.Load("account@example.test")
	if err != nil || !found || loaded.Password != "new-password" || loaded.TOTPSecret != "saved-secret" || loaded.CookieHeader != "session=new" {
		t.Fatal("migration lost a secret or replaced a newer credential")
	}
	assertNoSessionCredentials(t, path)
}

func assertNoSessionCredentials(t *testing.T, path string) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var stored struct {
		Accounts map[string]map[string]json.RawMessage `json:"accounts"`
	}
	if err := json.Unmarshal(raw, &stored); err != nil {
		t.Fatal(err)
	}
	for _, account := range stored.Accounts {
		if account["password"] != nil || account["totp_secret"] != nil {
			t.Fatal("session file contains account credentials")
		}
	}
}
