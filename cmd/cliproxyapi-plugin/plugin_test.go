package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"codex-autologin/internal/session"
)

func TestAccountManagementRoutesUseV8(t *testing.T) {
	routes := apiRouteList()
	if len(routes) == 0 {
		t.Fatal("no account management routes")
	}
	for _, route := range routes {
		if !strings.HasPrefix(route.Path, "/v8/management/codex-autologin/") {
			t.Fatalf("route %q is outside v8 management", route.Path)
		}
	}
}

func TestChallengeErrorsIdentifyTheFailedStage(t *testing.T) {
	for _, test := range []struct {
		err  error
		want string
	}{
		{challengeStageError{code: "token_exchange_failed", cause: errors.New("private detail")}, "token_exchange_failed"},
		{challengeStageError{code: "credential_save_failed", cause: errors.New("private detail")}, "credential_save_failed"},
		{errors.New("private detail"), "credential_save_failed"},
	} {
		if got := challengeErrorCode(test.err); got != test.want {
			t.Errorf("challengeErrorCode = %q, want %q", got, test.want)
		}
	}
	if got := classifyFailure("error: login failed: context deadline exceeded"); got != "network_timeout" {
		t.Errorf("network failure = %q", got)
	}
	if got := classifyFailure("error: phone verification cancelled"); got != "phone_verification_cancelled" {
		t.Errorf("phone cancellation = %q", got)
	}
	if got := classifyFailure("error: email otp required"); got != "email_code_required" {
		t.Errorf("missing email code = %q", got)
	}
	if got := classifyFailure("error: login failed: HTTP 429"); got != "rate_limited" {
		t.Errorf("rate limit = %q", got)
	}
	for _, test := range []struct{ output, want string }{
		{"error: OpenAI requires a password reset; rerun add with --add-password", "password_reset_required"},
		{"error: login completed without active session", "session_inactive"},
		{"error: login failed: POST auth.openai.com: HTTP 403", "access_denied"},
		{"error: login failed: POST auth.openai.com: HTTP 503", "upstream_unavailable"},
		{"error: login failed: chatgpt workspace selection: no workspaces in authentication session", "workspace_missing"},
		{"error: login initiation failed: fetch csrf: decode csrf token: invalid character", "login_start_failed"},
		{"error: login failed: check saved session: authentication session is missing", "session_check_failed"},
		{"error: login failed: sign in: read response: unexpected EOF", "sign_in_failed"},
		{"error: save account: permission denied", "account_store_failed"},
		{"error: login failed: select workspace: response invalid", "workspace_selection_failed"},
	} {
		if got := classifyFailure(test.output); got != test.want {
			t.Errorf("classifyFailure(%q) = %q, want %q", test.output, got, test.want)
		}
	}
}

func TestExpiredChallengeKeepsThePromptType(t *testing.T) {
	_, cancel := context.WithCancel(context.Background())
	attemptedAt := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	challenge := &challengeSession{state: "waiting", prompt: "email_otp", promptID: 2,
		startedAt: attemptedAt, cancel: cancel}
	challenge.stop()
	view := challenge.snapshot()
	if view["state"] != "cancelled" {
		t.Fatalf("expired challenge state = %v, want cancelled", view["state"])
	}
	if view["prompt_type"] != "email_otp" {
		t.Fatalf("expired challenge prompt = %v, want email_otp", view["prompt_type"])
	}
	if view["attempted_at"] != "2026-01-02T03:04:05Z" {
		t.Fatalf("expired challenge attempt time = %v", view["attempted_at"])
	}
}

func TestRecoverySnapshotShowsOnlyScheduledRetries(t *testing.T) {
	attemptedAt := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	for _, test := range []struct {
		state, code, prompt string
		want                string
	}{
		{"error", "network_timeout", "", "2026-01-02T03:34:05Z"},
		{"error", "password_failed", "", ""},
		{"waiting", "", "password", ""},
		{"cancelled", "", "email_otp", ""},
	} {
		session := &challengeSession{state: test.state, failureCode: test.code, prompt: test.prompt}
		view := recoverySnapshot(session, attemptedAt)
		if got, _ := view["next_retry_at"].(string); got != test.want {
			t.Errorf("%s/%s next_retry_at = %q, want %q", test.state, test.code, got, test.want)
		}
	}
}

func TestCachedWorkspaceDetailsRemainAvailableAfterDiscoveryFails(t *testing.T) {
	want := []session.WorkspaceDetails{{ID: "personal-id", Kind: "personal", Name: "Personal", PlanType: "plus"},
		{ID: "team-id", Kind: "team", Name: "Office", PlanType: "team"}}
	workspaces, cached, err := cachedWorkspaces(session.Session{WorkspaceDetails: want}, errors.New("session expired"))
	if err != nil || !cached || len(workspaces) != 2 {
		t.Fatalf("cached workspaces = %+v, cached = %t, err = %v", workspaces, cached, err)
	}
	if workspaces[0].ID != "personal-id" || workspaces[0].PlanType != "plus" ||
		workspaces[1].ID != "team-id" || workspaces[1].PlanType != "team" {
		t.Fatalf("cached workspaces lost identity or plan: %+v", workspaces)
	}
	discoveryErr := errors.New("session expired")
	if _, cached, err := cachedWorkspaces(session.Session{}, discoveryErr); cached || !errors.Is(err, discoveryErr) {
		t.Fatalf("missing cache should preserve the discovery failure: cached = %t, err = %v", cached, err)
	}
}

func TestAccountStatusWithoutSessionDoesNotRequireInteractiveLogin(t *testing.T) {
	previous := loadConfig()
	t.Cleanup(func() {
		currentConfig.Lock()
		currentConfig.value = previous
		currentConfig.Unlock()
	})
	path := filepath.Join(t.TempDir(), "sessions.json")
	if err := session.NewStore(path).SaveAccount("user@example.test", "", ""); err != nil {
		t.Fatal(err)
	}
	currentConfig.Lock()
	currentConfig.value.SessionFile = path
	currentConfig.Unlock()
	accounts, err := listAccounts()
	if err != nil || len(accounts) != 1 || accounts[0].HasSession {
		t.Fatalf("accounts = %+v, err = %v", accounts, err)
	}
	status, err := accountStatus("user@example.test")
	if err != nil || status.Active || status.Email != "user@example.test" || status.InactiveReason != "no saved session" {
		t.Fatalf("status = %+v, err = %v", status, err)
	}
	raw, err := json.Marshal(status)
	if err != nil || !strings.Contains(string(raw), `"inactive_reason":"no saved session"`) {
		t.Fatalf("public status = %s, err = %v", raw, err)
	}
}

func TestDetectPromptRecognizesHelperPrompts(t *testing.T) {
	cases := map[string]string{
		"Password for user@example.test: ":                                        "password",
		"Email OTP for user@example.test (u***@x): ":                              "email_otp",
		"Emailed code (blank to resend): ":                                        "email_otp_resend",
		"TOTP code or secret: ":                                                   "totp",
		"2FA code or secret: ":                                                    "totp",
		"Country (name/code, 'list', or +international number; 'cancel' stops): ": "phone_country",
		"Phone number ('country' changes country): ":                              "phone_number",
		"Delivery (sms/whatsapp) [sms]: ":                                         "phone_delivery",
		"Phone code (resend, sms/whatsapp, cancel): ":                             "phone_code",
		"New OpenAI password: ":                                                   "new_password",
		"  1) a@example.test\nSelect account [1-2]: ":                             "account",
		"Logging in...\n":                                                         "",
	}
	for output, want := range cases {
		if got := detectPrompt(output, "user@example.test"); got != want {
			t.Errorf("detectPrompt(%q) = %q, want %q", output, got, want)
		}
	}
}

func TestAuthorizationCodeAcceptsCallbackAfterAnsweredPrompt(t *testing.T) {
	authorization, err := newCodexAuthorization()
	if err != nil {
		t.Fatal(err)
	}
	callback := codexRedirectURI + "?code=abc&state=" + url.QueryEscape(authorization.state)
	code, err := authorization.authorizationCode("Password for a@example.test: Email OTP for a (x): " + callback + "\r\n")
	if err != nil || code != "abc" {
		t.Fatalf("code = %q, err = %v", code, err)
	}
}

func TestAuthorizationCodeRejectsForeignState(t *testing.T) {
	authorization, err := newCodexAuthorization()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = authorization.authorizationCode(codexRedirectURI + "?code=abc&state=other\n"); err == nil {
		t.Fatal("accepted a callback for another login")
	}
}

func TestBuildCodexCredentialMatchesCLIProxyAPIFormat(t *testing.T) {
	claims, _ := json.Marshal(map[string]any{"email": "user@example.test",
		"https://api.openai.com/auth": map[string]string{"chatgpt_account_id": "acc-123", "chatgpt_plan_type": "Plus Team"}})
	token := "e30." + base64.RawURLEncoding.EncodeToString(claims) + ".sig"
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	name, credential, err := buildCodexCredential(codexTokens{IDToken: token, AccessToken: "a", RefreshToken: "r", ExpiresIn: 60}, now)
	if err != nil {
		t.Fatal(err)
	}
	if name != "codex-1ce67b02-user@example.test-plus-team.json" {
		t.Errorf("name = %q", name)
	}
	if credential.Type != "codex" || credential.AccountID != "acc-123" || credential.Expire != "2026-01-02T03:05:05Z" {
		t.Errorf("credential = %+v", credential)
	}
}

func TestChallengeSpecRejectsUnsafeInput(t *testing.T) {
	for _, request := range []challengeStartRequest{
		{Action: "login", Email: "--help"},
		{Action: "login", Email: "user@example.test", Workspace: "a\nb"},
		{Action: "serve", Email: "user@example.test"},
	} {
		if _, err := challengeSpecFor(request); err == nil {
			t.Errorf("accepted %+v", request)
		}
	}
}

func TestRecoveryLoginRequestsFreshSavedSession(t *testing.T) {
	spec, err := challengeSpecFor(challengeStartRequest{
		Action: "login", Email: "user@example.test", Workspace: "team-id",
		FreshSession: true, TargetAuthIndex: "target-index",
	})
	if err != nil {
		t.Fatal(err)
	}
	args := strings.Join(spec.args, " ")
	if !strings.Contains(args, "--fresh-session") || !strings.Contains(args, "--workspace team-id") {
		t.Fatalf("recovery args = %q", args)
	}
}

func TestTargetCredentialMustMatchSignedInWorkspace(t *testing.T) {
	replacement := codexCredential{Type: "codex", Email: "user@example.test", AccountID: "team-id"}
	for _, test := range []struct {
		existing codexCredential
		matches  bool
	}{
		{codexCredential{Type: "codex", Email: "user@example.test", AccountID: "team-id"}, true},
		{codexCredential{Type: "codex", Email: "user@example.test", AccountID: "other-id"}, false},
		{codexCredential{Type: "codex", Email: "other@example.test", AccountID: "team-id"}, false},
		{codexCredential{Type: "other", Email: "user@example.test", AccountID: "team-id"}, false},
	} {
		if got := targetMatchesCredential(test.existing, replacement); got != test.matches {
			t.Errorf("targetMatchesCredential(%+v) = %t, want %t", test.existing, got, test.matches)
		}
	}
}

func TestNewWorkspaceActivationRejectsDifferentOAuthWorkspace(t *testing.T) {
	claims, _ := json.Marshal(map[string]any{"email": "user@example.test",
		"https://api.openai.com/auth": map[string]string{"chatgpt_account_id": "personal-id", "chatgpt_plan_type": "plus"}})
	token := "e30." + base64.RawURLEncoding.EncodeToString(claims) + ".sig"
	_, err := saveCodexCredentialForTarget(codexTokens{IDToken: token, AccessToken: "a", RefreshToken: "r", ExpiresIn: 60},
		"user@example.test", "team-id", "")
	if !errors.Is(err, errSignedInAccountMismatch) {
		t.Fatalf("new workspace activation error = %v, want signed-in workspace mismatch", err)
	}
}

func TestCredentialRefreshRetainsProxySettings(t *testing.T) {
	previous := []byte(`{"type":"codex","email":"user@example.test","account_id":"team-id","access_token":"old","disabled":true,"prefix":"team-","priority":3}`)
	replacement := codexCredential{Type: "codex", Email: "user@example.test", AccountID: "team-id", AccessToken: "new"}
	merged, err := mergeTargetCredential(previous, replacement)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err = json.Unmarshal(merged, &fields); err != nil {
		t.Fatal(err)
	}
	if fields["access_token"] != "new" || fields["disabled"] != true || fields["prefix"] != "team-" || fields["priority"] != float64(3) {
		t.Fatalf("credential refresh lost proxy settings: %v", fields)
	}
}

func TestBackgroundRecoverySelectsOnlyExpiredOrRejectedCredentials(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	for _, test := range []struct {
		name           string
		expires        string
		status         string
		requiresSignIn bool
		want           bool
	}{
		{"fresh", "2026-01-02T03:05:05Z", "", false, false},
		{"expired", "2026-01-02T03:03:05Z", "", false, true},
		{"rejected", "2026-01-02T03:05:05Z", "refresh failed: sign in required", false, true},
		{"revoked with future expiry", "2026-01-02T03:05:05Z", "unauthorized", true, true},
		{"unknown", "", "", false, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			got := credentialNeedsRecovery(codexCredential{Expire: test.expires}, test.requiresSignIn, test.status, now)
			if got != test.want {
				t.Fatalf("credentialNeedsRecovery = %t, want %t", got, test.want)
			}
		})
	}
}

func TestBackgroundRecoveryRetriesOnlyTransientFailuresAfterBackoff(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	for _, test := range []struct {
		state string
		code  string
		age   time.Duration
		want  bool
	}{
		{"error", "network_timeout", 29 * time.Minute, false},
		{"error", "network_timeout", 30 * time.Minute, true},
		{"error", "rate_limited", 30 * time.Minute, true},
		{"error", "password_failed", time.Hour, false},
		{"waiting", "", time.Hour, false},
		{"cancelled", "", time.Hour, true},
	} {
		got := shouldRetryRecovery(map[string]any{"state": test.state, "error_code": test.code}, now.Add(-test.age), now)
		if got != test.want {
			t.Errorf("state %s, code %s, age %s: retry = %t, want %t", test.state, test.code, test.age, got, test.want)
		}
	}
}

func TestBackgroundRecoveryRetriesTimeoutWithoutUserPrompt(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	last := now.Add(-recoveryRetryInterval - time.Second)
	if !shouldRetryRecovery(map[string]any{"state": "cancelled"}, last, now) {
		t.Fatal("an attempt that timed out before asking for input should retry")
	}
	if shouldRetryRecovery(map[string]any{"state": "cancelled", "prompt_type": "email_otp"}, last, now) {
		t.Fatal("retry would request another email code without user action")
	}
}
