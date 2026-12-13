package main

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"time"
)

const (
	recoveryScanInterval       = time.Minute
	workspaceDiscoveryInterval = 15 * time.Minute
	recoveryRetryInterval      = 30 * time.Minute
)

type proxyAuthEntry struct {
	AuthIndex      string `json:"auth_index"`
	Type           string `json:"type"`
	Disabled       bool   `json:"disabled"`
	RuntimeOnly    bool   `json:"runtime_only"`
	StatusMessage  string `json:"status_message"`
	RequiresSignIn bool   `json:"requires_sign_in"`
}

type proxyAuthList struct {
	Files []proxyAuthEntry `json:"files"`
}

type recoveryWorker struct {
	mu                   sync.Mutex
	cancel               context.CancelFunc
	done                 chan struct{}
	attempts             map[string]*challengeSession
	autoAttempts         map[string]bool
	accountAttempts      map[string]*challengeSession
	workspaceAttempts    map[string]*challengeSession
	discovered           map[string][]string
	lastDiscovery        map[string]time.Time
	lastAttempt          map[string]time.Time
	freshAttempt         map[string]bool
	lastAccountAttempt   map[string]time.Time
	lastWorkspaceAttempt map[string]time.Time
}

var automaticRecovery = &recoveryWorker{attempts: make(map[string]*challengeSession),
	autoAttempts:    make(map[string]bool),
	accountAttempts: make(map[string]*challengeSession), workspaceAttempts: make(map[string]*challengeSession),
	discovered: make(map[string][]string), lastDiscovery: make(map[string]time.Time),
	lastAttempt: make(map[string]time.Time), lastAccountAttempt: make(map[string]time.Time),
	freshAttempt:         make(map[string]bool),
	lastWorkspaceAttempt: make(map[string]time.Time)}

func (worker *recoveryWorker) start() {
	worker.stop()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	worker.mu.Lock()
	worker.cancel, worker.done = cancel, done
	worker.attempts = make(map[string]*challengeSession)
	worker.autoAttempts = make(map[string]bool)
	worker.accountAttempts = make(map[string]*challengeSession)
	worker.workspaceAttempts = make(map[string]*challengeSession)
	worker.discovered = make(map[string][]string)
	worker.lastDiscovery = make(map[string]time.Time)
	worker.lastAttempt = make(map[string]time.Time)
	worker.freshAttempt = make(map[string]bool)
	worker.lastAccountAttempt = make(map[string]time.Time)
	worker.lastWorkspaceAttempt = make(map[string]time.Time)
	worker.mu.Unlock()
	go func() {
		defer close(done)
		timer := time.NewTimer(2 * time.Second)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		ticker := time.NewTicker(recoveryScanInterval)
		defer ticker.Stop()
		for {
			worker.scan(time.Now())
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
}

func (worker *recoveryWorker) stop() {
	worker.mu.Lock()
	cancel, done := worker.cancel, worker.done
	worker.cancel, worker.done = nil, nil
	worker.mu.Unlock()
	if cancel != nil {
		cancel()
		<-done
	}
}

func (worker *recoveryWorker) scan(now time.Time) {
	accounts, err := listAccounts()
	if err != nil {
		return
	}
	known := make(map[string]bool, len(accounts))
	seen := make(map[string]map[string]bool, len(accounts))
	for _, account := range accounts {
		email := strings.ToLower(account.Email)
		known[email] = true
		seen[email] = make(map[string]bool, len(account.KnownWorkspaces))
		for _, workspace := range account.KnownWorkspaces {
			seen[email][workspace] = true
		}
	}
	raw, err := callHost("host.auth.list", struct{}{})
	if err != nil {
		return
	}
	var listed proxyAuthList
	if json.Unmarshal(raw, &listed) != nil {
		return
	}
	for _, file := range listed.Files {
		if file.AuthIndex == "" || file.RuntimeOnly || !strings.EqualFold(file.Type, "codex") {
			continue
		}
		worker.scanCredential(file, known, seen, now)
	}
	for _, account := range accounts {
		worker.scanAccount(account, listed.Files, now)
	}
}

func (worker *recoveryWorker) scanAccount(account accountSummary, files []proxyAuthEntry, now time.Time) {
	email := strings.ToLower(account.Email)
	worker.mu.Lock()
	statusAttempt := worker.accountAttempts[email]
	lastDiscovery := worker.lastDiscovery[email]
	workspaces := worker.discovered[email]
	lastAccountAttempt := worker.lastAccountAttempt[email]
	worker.mu.Unlock()
	if !hasAccountCredential(email, files) {
		if statusAttempt == nil {
			worker.startAccountStatus(account.Email, now)
			return
		}
		status := statusAttempt.snapshot()
		if status["state"] != "done" {
			if shouldRetryRecovery(status, lastAccountAttempt, now) {
				worker.startAccountStatus(account.Email, now)
			}
			return
		}
	}
	if lastDiscovery.IsZero() || now.Sub(lastDiscovery) >= workspaceDiscoveryInterval {
		worker.mu.Lock()
		worker.lastDiscovery[email] = now
		worker.mu.Unlock()
		found, err := accountWorkspaces(account.Email)
		if err == nil {
			workspaces = workspaces[:0]
			for _, workspace := range found {
				if workspace.ID != "" {
					workspaces = append(workspaces, workspace.ID)
				}
			}
			worker.mu.Lock()
			worker.discovered[email] = workspaces
			worker.mu.Unlock()
		}
	}
	for _, workspace := range workspaces {
		if worker.workspaceExists(account.Email, workspace, files) {
			continue
		}
		if workspaceSeen(account.KnownWorkspaces, workspace) {
			continue
		}
		key := workspaceAttemptKey(email, workspace)
		worker.mu.Lock()
		previous := worker.workspaceAttempts[key]
		lastAttempt := worker.lastWorkspaceAttempt[key]
		worker.mu.Unlock()
		if previous != nil {
			status := previous.snapshot()
			if status["state"] == "running" || status["state"] == "waiting" {
				return
			}
			if !shouldRetryRecovery(status, lastAttempt, now) {
				continue
			}
		}
		worker.startWorkspace(account.Email, workspace, now)
		return
	}
}

func workspaceSeen(known []string, workspace string) bool {
	for _, item := range known {
		if item == workspace {
			return true
		}
	}
	return false
}

func workspaceAttemptKey(email, workspace string) string {
	return strings.ToLower(email) + "::" + workspace
}

func hasAccountCredential(email string, files []proxyAuthEntry) bool {
	for _, file := range files {
		if file.AuthIndex == "" || !strings.EqualFold(file.Type, "codex") {
			continue
		}
		raw, err := callHost("host.auth.get", map[string]string{"auth_index": file.AuthIndex})
		if err != nil {
			continue
		}
		var saved hostAuthGetResponse
		var credential codexCredential
		if json.Unmarshal(raw, &saved) == nil && json.Unmarshal(saved.JSON, &credential) == nil &&
			strings.EqualFold(credential.Email, email) {
			return true
		}
	}
	return false
}

func (worker *recoveryWorker) workspaceExists(email, workspace string, files []proxyAuthEntry) bool {
	for _, file := range files {
		if file.AuthIndex == "" || !strings.EqualFold(file.Type, "codex") {
			continue
		}
		raw, err := callHost("host.auth.get", map[string]string{"auth_index": file.AuthIndex})
		if err != nil {
			continue
		}
		var saved hostAuthGetResponse
		var credential codexCredential
		if json.Unmarshal(raw, &saved) == nil && json.Unmarshal(saved.JSON, &credential) == nil &&
			strings.EqualFold(credential.Email, email) && credential.AccountID == workspace {
			return true
		}
	}
	return false
}

func (worker *recoveryWorker) startAccountStatus(email string, now time.Time) {
	spec, err := challengeSpecFor(challengeStartRequest{Action: "status", Email: email})
	if err != nil {
		return
	}
	session, err := challenges.start(spec)
	if err != nil {
		return
	}
	worker.mu.Lock()
	worker.accountAttempts[strings.ToLower(email)] = session
	worker.lastAccountAttempt[strings.ToLower(email)] = now
	worker.mu.Unlock()
}

func (worker *recoveryWorker) startWorkspace(email, workspace string, now time.Time) {
	spec, err := challengeSpecFor(challengeStartRequest{Action: "login", Email: email, Workspace: workspace})
	if err != nil {
		return
	}
	session, err := challenges.start(spec)
	if err != nil {
		return
	}
	worker.mu.Lock()
	key := workspaceAttemptKey(email, workspace)
	worker.workspaceAttempts[key] = session
	worker.lastWorkspaceAttempt[key] = now
	worker.mu.Unlock()
}

func (worker *recoveryWorker) scanCredential(file proxyAuthEntry, known map[string]bool,
	seen map[string]map[string]bool, now time.Time) {
	raw, err := callHost("host.auth.get", map[string]string{"auth_index": file.AuthIndex})
	if err != nil {
		return
	}
	var saved hostAuthGetResponse
	if json.Unmarshal(raw, &saved) != nil {
		return
	}
	var credential codexCredential
	if json.Unmarshal(saved.JSON, &credential) != nil || !known[strings.ToLower(credential.Email)] {
		return
	}
	email := strings.ToLower(credential.Email)
	if credential.AccountID != "" && !seen[email][credential.AccountID] {
		store, err := accountStore()
		if err != nil {
			logWarning("codex-autologin: could not record managed workspace", map[string]string{"stage": "open_store"})
		} else if err = store.MarkWorkspaceSeen(email, credential.AccountID); err != nil {
			logWarning("codex-autologin: could not record managed workspace", map[string]string{"stage": "save"})
		} else {
			seen[email][credential.AccountID] = true
		}
	}
	if file.Disabled {
		worker.clearCredential(file.AuthIndex)
		return
	}
	if !credentialNeedsRecovery(credential, file.RequiresSignIn, file.StatusMessage, now) {
		worker.clearCredential(file.AuthIndex)
		return
	}
	if credential.AccountID == "" {
		return
	}
	worker.mu.Lock()
	previous := worker.attempts[file.AuthIndex]
	lastAttempt := worker.lastAttempt[file.AuthIndex]
	freshAttempted := worker.freshAttempt[file.AuthIndex]
	worker.mu.Unlock()
	fresh := false
	if previous != nil {
		snapshot := previous.snapshot()
		fresh = snapshot["state"] == "error" && snapshot["error_code"] == "session_rejected" && !freshAttempted
		if !fresh && !shouldRetryRecovery(snapshot, lastAttempt, now) {
			return
		}
		fresh = fresh || freshAttempted
	}
	spec, err := challengeSpecFor(challengeStartRequest{
		Action: "login", Email: credential.Email, Workspace: credential.AccountID,
		FreshSession: fresh, TargetAuthIndex: file.AuthIndex,
	})
	if err != nil {
		return
	}
	session, err := challenges.start(spec)
	if err != nil {
		return
	}
	worker.trackAuto(file.AuthIndex, session, now, fresh)
}

func (worker *recoveryWorker) clearCredential(authIndex string) {
	worker.mu.Lock()
	session := worker.attempts[authIndex]
	auto := worker.autoAttempts[authIndex]
	delete(worker.attempts, authIndex)
	delete(worker.autoAttempts, authIndex)
	delete(worker.lastAttempt, authIndex)
	delete(worker.freshAttempt, authIndex)
	worker.mu.Unlock()
	if auto && session != nil {
		session.stop()
	}
}

func credentialNeedsRecovery(credential codexCredential, requiresSignIn bool, statusMessage string, now time.Time) bool {
	if requiresSignIn || strings.Contains(strings.ToLower(statusMessage), "sign in required") {
		return true
	}
	expiry, err := time.Parse(time.RFC3339, credential.Expire)
	return err == nil && !expiry.After(now)
}

func (worker *recoveryWorker) track(authIndex string, session *challengeSession) {
	if authIndex == "" {
		return
	}
	worker.mu.Lock()
	worker.attempts[authIndex] = session
	worker.autoAttempts[authIndex] = false
	worker.lastAttempt[authIndex] = time.Now()
	worker.mu.Unlock()
}

func (worker *recoveryWorker) trackAuto(authIndex string, session *challengeSession, now time.Time, fresh bool) {
	worker.mu.Lock()
	worker.attempts[authIndex] = session
	worker.autoAttempts[authIndex] = true
	worker.lastAttempt[authIndex] = now
	worker.freshAttempt[authIndex] = fresh
	worker.mu.Unlock()
}

func shouldRetryRecovery(snapshot map[string]any, lastAttempt, now time.Time) bool {
	if now.Sub(lastAttempt) < recoveryRetryInterval {
		return false
	}
	if snapshot["state"] == "cancelled" {
		return snapshot["prompt_type"] == nil
	}
	if snapshot["state"] != "error" {
		return false
	}
	switch snapshot["error_code"] {
	case "network_timeout", "rate_limited", "upstream_unavailable", "helper_failed", "login_failed":
		return true
	default:
		return false
	}
}

func (worker *recoveryWorker) trackAccount(email string, session *challengeSession) {
	worker.mu.Lock()
	worker.accountAttempts[strings.ToLower(email)] = session
	worker.lastAccountAttempt[strings.ToLower(email)] = time.Now()
	worker.mu.Unlock()
}

func (worker *recoveryWorker) trackWorkspace(email string, session *challengeSession) {
	worker.mu.Lock()
	key := workspaceAttemptKey(email, session.workspace)
	worker.workspaceAttempts[key] = session
	worker.lastWorkspaceAttempt[key] = time.Now()
	worker.mu.Unlock()
}

func (worker *recoveryWorker) snapshots() map[string]map[string]any {
	worker.mu.Lock()
	copy := make(map[string]*challengeSession, len(worker.attempts))
	attempted := make(map[string]time.Time, len(worker.attempts))
	for index, session := range worker.attempts {
		copy[index] = session
		attempted[index] = worker.lastAttempt[index]
	}
	worker.mu.Unlock()
	result := make(map[string]map[string]any, len(copy))
	for index, session := range copy {
		result[index] = recoverySnapshot(session, attempted[index])
	}
	return result
}

func (worker *recoveryWorker) accountSnapshots() map[string]map[string]any {
	worker.mu.Lock()
	copy := make(map[string]*challengeSession, len(worker.accountAttempts))
	attempted := make(map[string]time.Time, len(worker.accountAttempts)+len(worker.workspaceAttempts))
	for email, session := range worker.accountAttempts {
		copy[email] = session
		attempted[email] = worker.lastAccountAttempt[email]
	}
	for key, session := range worker.workspaceAttempts {
		copy[key] = session
		attempted[key] = worker.lastWorkspaceAttempt[key]
	}
	worker.mu.Unlock()
	result := make(map[string]map[string]any, len(copy))
	for email, session := range copy {
		result[email] = recoverySnapshot(session, attempted[email])
	}
	return result
}

func recoverySnapshot(session *challengeSession, attempted time.Time) map[string]any {
	view := session.snapshot()
	if !attempted.IsZero() && shouldRetryRecovery(view, attempted, attempted.Add(recoveryRetryInterval)) {
		view["next_retry_at"] = attempted.Add(recoveryRetryInterval).UTC().Format(time.RFC3339)
	}
	return view
}
