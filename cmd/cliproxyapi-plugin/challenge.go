package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/creack/pty"
	"golang.org/x/term"
)

const (
	challengeLifetime  = 10 * time.Minute
	challengeRetention = 5 * time.Minute
	maxActiveSessions  = 16
	maxStoredSessions  = 128
)

var errChallengeCapacity = errors.New("too many active account challenges")

// challengeSession runs one interactive codex-autologin command on a pseudo terminal
// so management clients can answer its password, email code, and 2FA prompts.
type challengeSession struct {
	mu            sync.Mutex
	id            string
	action        string
	email         string
	workspace     string
	targetIndex   string
	state         string
	startedAt     time.Time
	prompt        string
	promptMessage string
	promptID      int
	pendingOutput string
	allOutput     string
	recoveryCodes string
	failureCode   string
	credential    string
	onSuccess     func(output string) (string, error)
	terminal      *os.File
	cancel        context.CancelFunc
	command       *exec.Cmd
	readDone      chan struct{}
}

type challengeRegistry struct {
	mu       sync.Mutex
	sessions map[string]*challengeSession
}

var challenges = &challengeRegistry{sessions: make(map[string]*challengeSession)}

type challengeSpec struct {
	action      string
	email       string
	workspace   string
	targetIndex string
	args        []string
	onSuccess   func(output string) (string, error)
}

type challengeStageError struct {
	code  string
	cause error
}

func (failure challengeStageError) Error() string { return failure.cause.Error() }
func (failure challengeStageError) Unwrap() error { return failure.cause }

func challengeErrorCode(err error) string {
	var stage challengeStageError
	if errors.As(err, &stage) {
		return stage.code
	}
	return "credential_save_failed"
}

func (registry *challengeRegistry) start(spec challengeSpec) (*challengeSession, error) {
	registry.mu.Lock()
	defer registry.mu.Unlock()
	if len(registry.sessions) >= maxStoredSessions || registry.activeCount() >= maxActiveSessions {
		return nil, errChallengeCapacity
	}
	id, err := randomHex(16)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), challengeLifetime)
	command, terminal, err := startHelperOnTerminal(ctx, spec.args)
	if err != nil {
		cancel()
		return nil, err
	}
	session := &challengeSession{id: id, action: spec.action, email: spec.email, workspace: spec.workspace,
		targetIndex: spec.targetIndex, state: "running", startedAt: time.Now().UTC(), onSuccess: spec.onSuccess,
		terminal: terminal, cancel: cancel, command: command, readDone: make(chan struct{})}
	registry.sessions[id] = session
	go session.readOutput()
	go session.finish(registry, ctx)
	return session, nil
}

func startHelperOnTerminal(ctx context.Context, args []string) (*exec.Cmd, *os.File, error) {
	command := exec.CommandContext(ctx, loadConfig().Executable, args...)
	terminal, err := pty.Start(command)
	if err != nil {
		return nil, nil, fmt.Errorf("start codex-autologin: %w", err)
	}
	if _, err = term.MakeRaw(int(terminal.Fd())); err != nil {
		_ = terminal.Close()
		_ = command.Process.Kill()
		_ = command.Wait()
		return nil, nil, fmt.Errorf("configure codex-autologin terminal: %w", err)
	}
	return command, terminal, nil
}

func (registry *challengeRegistry) activeCount() int {
	count := 0
	for _, session := range registry.sessions {
		session.mu.Lock()
		if session.state == "running" || session.state == "waiting" {
			count++
		}
		session.mu.Unlock()
	}
	return count
}

func (registry *challengeRegistry) get(id string) *challengeSession {
	registry.mu.Lock()
	defer registry.mu.Unlock()
	return registry.sessions[id]
}

func (registry *challengeRegistry) stopAll() {
	registry.mu.Lock()
	sessions := make([]*challengeSession, 0, len(registry.sessions))
	for _, session := range registry.sessions {
		sessions = append(sessions, session)
	}
	registry.mu.Unlock()
	for _, session := range sessions {
		session.stop()
	}
}

func (session *challengeSession) readOutput() {
	defer close(session.readDone)
	buffer := make([]byte, 1024)
	for {
		n, err := session.terminal.Read(buffer)
		if n > 0 {
			session.capture(string(buffer[:n]))
		}
		if err != nil {
			return
		}
	}
}

func (session *challengeSession) capture(fragment string) {
	session.mu.Lock()
	defer session.mu.Unlock()
	session.pendingOutput = tailOutput(session.pendingOutput + fragment)
	session.allOutput = tailOutput(session.allOutput + fragment)
	if codes := extractRecoveryCodes(session.allOutput); codes != "" {
		session.recoveryCodes = codes
	}
	if session.state != "running" {
		return
	}
	if prompt := detectPrompt(session.pendingOutput, session.email); prompt != "" {
		if prompt == "email" {
			if _, err := io.WriteString(session.terminal, session.email+"\n"); err == nil {
				session.pendingOutput = ""
				return
			}
		}
		session.prompt = prompt
		session.promptMessage = session.pendingOutput[strings.LastIndex(session.pendingOutput, "\n")+1:]
		session.promptID++
		session.state = "waiting"
		session.pendingOutput = ""
	}
}

func (session *challengeSession) finish(registry *challengeRegistry, ctx context.Context) {
	err := session.command.Wait()
	_ = session.terminal.Close()
	<-session.readDone
	session.mu.Lock()
	output := session.allOutput
	session.allOutput, session.pendingOutput = "", ""
	cancelled := ctx.Err() != nil || session.state == "cancelled"
	session.mu.Unlock()

	state, failure, credential := "done", "", ""
	switch {
	case cancelled:
		state = "cancelled"
	case err != nil:
		state, failure = "error", classifyFailure(output)
	case session.onSuccess != nil:
		credential, err = session.onSuccess(output)
		if err != nil {
			state, failure = "error", challengeErrorCode(err)
			logWarning("codex-autologin: account operation failed", map[string]string{"action": session.action, "stage": failure})
		}
	}
	session.mu.Lock()
	session.state, session.failureCode, session.credential = state, failure, credential
	if state == "done" {
		session.prompt = ""
	}
	session.mu.Unlock()
	session.cancel()
	time.AfterFunc(challengeRetention, func() {
		registry.mu.Lock()
		delete(registry.sessions, session.id)
		registry.mu.Unlock()
	})
}

func (session *challengeSession) submit(promptID int, value string) error {
	session.mu.Lock()
	defer session.mu.Unlock()
	if session.state != "waiting" || session.promptID != promptID {
		return errors.New("account challenge prompt has changed")
	}
	allowEmpty := session.prompt == "email_otp_resend" || session.prompt == "phone_delivery" || session.prompt == "phone_number"
	if !validAnswer(value, allowEmpty) {
		return errors.New("invalid account challenge response")
	}
	if _, err := io.WriteString(session.terminal, value+"\n"); err != nil {
		return fmt.Errorf("write account challenge response: %w", err)
	}
	session.state = "running"
	session.prompt = ""
	return nil
}

func (session *challengeSession) stop() {
	session.mu.Lock()
	if session.state == "running" || session.state == "waiting" {
		session.state = "cancelled"
	}
	session.mu.Unlock()
	session.cancel()
}

// snapshot is the public view of a session; recovery codes are handed out only once.
func (session *challengeSession) snapshot() map[string]any {
	session.mu.Lock()
	defer session.mu.Unlock()
	view := map[string]any{"id": session.id, "action": session.action, "email": session.email, "state": session.state}
	if !session.startedAt.IsZero() {
		view["attempted_at"] = session.startedAt.Format(time.RFC3339)
	}
	if session.workspace != "" {
		view["workspace"] = session.workspace
	}
	if session.targetIndex != "" {
		view["target_auth_index"] = session.targetIndex
	}
	if session.state == "waiting" || session.state == "cancelled" && session.prompt != "" {
		view["prompt_type"] = session.prompt
		if session.state == "waiting" {
			view["prompt_id"] = session.promptID
		}
		if session.prompt == "phone_country" || session.prompt == "phone_number" || session.prompt == "phone_delivery" || session.prompt == "phone_code" {
			view["prompt_message"] = session.promptMessage
		}
	}
	if session.state == "error" {
		view["error_code"] = session.failureCode
	}
	if session.credential != "" {
		view["credential"] = session.credential
	}
	if (session.state == "done" || session.state == "error") && session.recoveryCodes != "" {
		view["recovery_codes"] = splitRecoveryCodes(session.recoveryCodes)
		session.recoveryCodes = ""
	}
	return view
}

func randomHex(size int) (string, error) {
	buffer := make([]byte, size)
	if _, err := rand.Read(buffer); err != nil {
		return "", fmt.Errorf("generate random id: %w", err)
	}
	return hex.EncodeToString(buffer), nil
}
