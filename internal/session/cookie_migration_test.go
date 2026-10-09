package session

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLegacyCookiesRequireFreshLogin(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sessions.json")
	raw := `{"accounts":{"user@example.test":{"email":"user@example.test","password":"test-password","totp_secret":"test-secret","cookie_header":"mixed=old","access_token":"old-token"}}}`
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	account, found, err := NewStore(path).Load("user@example.test")
	if err != nil || !found {
		t.Fatalf("legacy account load: found %v, error %v", found, err)
	}
	if account.CookieHeader != "" || account.AccessToken != "" || account.Password != "test-password" || account.TOTPSecret != "test-secret" {
		t.Fatal("legacy cookie migration did not preserve credentials and invalidate mixed cookies")
	}
}

func TestScopedCookiesSurviveSave(t *testing.T) {
	store := NewStore(filepath.Join(t.TempDir(), "sessions.json"))
	account := Session{Email: "user@example.test", CookieHeader: "chat=value", AuthCookieHeader: "auth=value"}
	if err := store.Save(account); err != nil {
		t.Fatal(err)
	}
	stored, found, err := store.Load(account.Email)
	if err != nil || !found || stored.CookieHeader != account.CookieHeader || stored.AuthCookieHeader != account.AuthCookieHeader {
		t.Fatal("scoped cookies were lost while saving")
	}
}
