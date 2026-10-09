package session

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
)

func TestStoreConcurrentSaves(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sessions.json")
	var pending sync.WaitGroup
	start := make(chan struct{})
	for i := range 32 {
		pending.Go(func() {
			<-start
			if err := NewStore(path).Save(Session{Email: fmt.Sprintf("user%d@example.test", i)}); err != nil {
				t.Error(err)
			}
		})
	}
	close(start)
	pending.Wait()
	accounts, err := NewStore(path).List()
	if err != nil {
		t.Fatal(err)
	}
	if len(accounts) != 32 {
		t.Fatalf("only %d of 32 saved accounts survived", len(accounts))
	}
}

func TestSessionWriterProcess(t *testing.T) {
	if os.Getenv("SESSION_STORE_TEST_WRITER") != "1" {
		return
	}
	store := NewStore(os.Getenv("SESSION_STORE_TEST_PATH"))
	if err := store.SaveAccount(os.Getenv("SESSION_STORE_TEST_EMAIL"), "test-password", "test-secret"); err != nil {
		t.Fatal(err)
	}
}

func TestStoreConcurrentProcesses(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sessions.json")
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	var commands []*exec.Cmd
	for i := range 8 {
		cmd := exec.Command(executable, "-test.run=^TestSessionWriterProcess$")
		cmd.Env = append(os.Environ(), "SESSION_STORE_TEST_WRITER=1", "SESSION_STORE_TEST_PATH="+path,
			fmt.Sprintf("SESSION_STORE_TEST_EMAIL=user%d@example.test", i))
		cmd.Stderr = &bytes.Buffer{}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		commands = append(commands, cmd)
	}
	for _, cmd := range commands {
		if err := cmd.Wait(); err != nil {
			t.Errorf("writer failed: %v: %s", err, cmd.Stderr)
		}
	}
	accounts, err := NewStore(path).List()
	if err != nil || len(accounts) != 8 {
		t.Fatalf("saved %d of 8 accounts; error %v", len(accounts), err)
	}
}
