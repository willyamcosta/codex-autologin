package session

import (
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestStoreRoundTrip(t *testing.T) {
	tempDir := t.TempDir()
	storePath := filepath.Join(tempDir, "sessions.json")
	store := NewStore(storePath)

	sess := Session{
		Email:        "alpha@example.test",
		CookieHeader: "__Secure-next-auth.session-token=tok123",
		AccessToken:  "access-tok-1",
		ExpiresAt:    time.Now().Add(time.Hour).Truncate(time.Second),
	}

	if err := store.Save(sess); err != nil {
		t.Fatalf("Save() error = %v", err)
	}

	loaded, found, err := store.Load("alpha@example.test")
	if err != nil || !found {
		t.Fatalf("Load(alpha) found=%v error=%v", found, err)
	}
	if loaded.CookieHeader != sess.CookieHeader {
		t.Errorf("CookieHeader = %q, want %q", loaded.CookieHeader, sess.CookieHeader)
	}

	singleLoaded, found, err := store.Load("")
	if err != nil || !found {
		t.Fatalf("Load(single) found=%v error=%v", found, err)
	}
	if singleLoaded.Email != "alpha@example.test" {
		t.Errorf("single email = %q, want alpha@example.test", singleLoaded.Email)
	}
}

func TestStoreMultipleAccounts(t *testing.T) {
	tempDir := t.TempDir()
	storePath := filepath.Join(tempDir, "sessions.json")
	store := NewStore(storePath)

	sess1 := Session{Email: "user1@example.test", CookieHeader: "sess1"}
	sess2 := Session{Email: "user2@example.test", CookieHeader: "sess2"}

	if err := store.Save(sess1); err != nil {
		t.Fatalf("Save(user1) error = %v", err)
	}
	if err := store.Save(sess2); err != nil {
		t.Fatalf("Save(user2) error = %v", err)
	}

	list, err := store.List()
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}
	if len(list) != 2 {
		t.Fatalf("List() count = %d, want 2", len(list))
	}

	_, _, err = store.Load("")
	if !errors.Is(err, ErrMultipleAccounts) {
		t.Fatalf("Load(\"\") error = %v, want ErrMultipleAccounts", err)
	}

	loaded2, found, err := store.Load("user2@example.test")
	if err != nil || !found {
		t.Fatalf("Load(user2) found=%v error=%v", found, err)
	}
	if loaded2.CookieHeader != "sess2" {
		t.Errorf("loaded2 CookieHeader = %q, want sess2", loaded2.CookieHeader)
	}

	if err := store.Delete("user1@example.test"); err != nil {
		t.Fatalf("Delete(user1) error = %v", err)
	}

	_, found, err = store.Load("user1@example.test")
	if err != nil || found {
		t.Errorf("Load(user1) after delete found=%v, want false", found)
	}

	remaining, found, err := store.Load("")
	if err != nil || !found {
		t.Fatalf("Load(\"\") after deleting user1: found=%v, error=%v", found, err)
	}
	if remaining.Email != "user2@example.test" {
		t.Errorf("remaining email = %q, want user2@example.test", remaining.Email)
	}
}

func TestStoreMissingFileReturnsNotFound(t *testing.T) {
	tempDir := t.TempDir()
	store := NewStore(filepath.Join(tempDir, "missing.json"))

	sess, found, err := store.Load("test@example.test")
	if err != nil {
		t.Fatalf("Load() unexpected error = %v", err)
	}
	if found || sess.Email != "" {
		t.Errorf("Load() returned found=%v session=%+v", found, sess)
	}
}

func TestSaveAccountCredentials(t *testing.T) {
	tempDir := t.TempDir()
	store := NewStore(filepath.Join(tempDir, "sessions.json"))

	if err := store.SaveAccount("bob@example.test", "bobpass", "BOBTOTP"); err != nil {
		t.Fatalf("SaveAccount(bob) error = %v", err)
	}
	if err := store.SaveAccount("alice@example.test", "alicepass", "ALICETOTP"); err != nil {
		t.Fatalf("SaveAccount(alice) error = %v", err)
	}

	loadedAlice, found, err := store.Load("alice@example.test")
	if err != nil || !found {
		t.Fatalf("Load(alice) error = %v, found = %v", err, found)
	}
	if loadedAlice.Email != "alice@example.test" || loadedAlice.Password != "alicepass" || loadedAlice.TOTPSecret != "ALICETOTP" {
		t.Errorf("loadedAlice = %+v, want alice credentials", loadedAlice)
	}

	if err := store.Save(Session{Email: "alice@example.test", CookieHeader: "cookie=123"}); err != nil {
		t.Fatalf("Save(alice) error = %v", err)
	}
	updatedAlice, found, err := store.Load("alice@example.test")
	if err != nil || !found {
		t.Fatalf("Load(alice) error = %v", err)
	}
	if updatedAlice.Password != "alicepass" || updatedAlice.TOTPSecret != "ALICETOTP" || updatedAlice.CookieHeader != "cookie=123" {
		t.Errorf("updatedAlice = %+v, want preserved credentials with updated cookie", updatedAlice)
	}
}
