package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"codex-autologin/internal/auth"
	"codex-autologin/internal/session"
)

type phoneCLITestAPI struct {
	mu       sync.Mutex
	callback string
	sends    int
	resends  int
	switches int
	checks   int
	number   string
}

func TestPhoneCLICorrectsRetriesAndChangesNumber(t *testing.T) {
	var notified atomic.Bool
	listener := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { notified.Store(true) }))
	t.Cleanup(listener.Close)
	api := &phoneCLITestAPI{callback: listener.URL + "/auth/callback?code=phone-login&state=test-state"}
	proxy := startTwoFactorTestProxy(t, api)
	authURL := "https://auth.openai.com/oauth/authorize?response_type=code&client_id=test&state=test-state&redirect_uri=" + url.QueryEscape(listener.URL+"/auth/callback")
	input := "United States\n2025550123\nsms\n2025550124\nwhatsapp\n654321\nresend\nsms\nchange\n2025550125\nwhatsapp\n123456\n"
	dir := t.TempDir()
	output, err := runTwoFactorCLI(t, dir, proxy, authURL, input)
	if err != nil || !notified.Load() {
		t.Fatalf("phone login failed: %v; output %s", err, output)
	}
	for _, text := range []string{"already in use", "incorrect", "New code sent", "replacement number"} {
		if !strings.Contains(output, text) {
			t.Fatalf("missing phone feedback: %s", text)
		}
	}
	for _, private := range []string{"2025550123", "2025550124", "2025550125", "654321", "123456"} {
		if strings.Contains(output, private) {
			t.Fatal("phone number or code appeared in command output")
		}
	}
	stored, found, err := session.NewStore(filepath.Join(dir, "sessions.json")).Load("user@example.test")
	if err != nil || !found || stored.AccessToken != "phone-session" {
		t.Fatal("completed phone login was not saved")
	}
	api.mu.Lock()
	defer api.mu.Unlock()
	if api.sends != 3 || api.resends != 1 || api.switches != 1 || api.checks != 2 || api.number != "+12025550125" {
		t.Fatalf("phone actions did not finish as requested: sends %d, resends %d, switches %d, checks %d", api.sends, api.resends, api.switches, api.checks)
	}
}

func (api *phoneCLITestAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	api.mu.Lock()
	defer api.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	switch r.URL.Path {
	case "/oauth/authorize":
		http.Redirect(w, r, "https://auth.openai.com/add-phone", http.StatusFound)
	case "/add-phone":
		_, _ = w.Write([]byte(`{}`))
	case "/api/accounts/client_auth_session_dump":
		_, _ = w.Write([]byte(`{"client_auth_session":{"multi_channel_allowed":true}}`))
	case "/backend-api/sentinel/req":
		_, _ = w.Write([]byte(`{"token":"test-token","proofofwork":{"required":false}}`))
	case "/api/accounts/add-phone/send":
		api.answerSend(w, r)
	case "/api/accounts/phone-otp/resend":
		api.resends++
		_, _ = w.Write([]byte(`{}`))
	case "/api/accounts/phone-otp/send":
		api.switches++
		_, _ = w.Write([]byte(`{}`))
	case "/api/accounts/phone-otp/validate":
		api.answerCode(w, r)
	case "/api/auth/session":
		_, _ = w.Write([]byte(`{"accessToken":"phone-session"}`))
	default:
		http.Error(w, "unexpected test request", http.StatusNotFound)
	}
}

func (api *phoneCLITestAPI) answerSend(w http.ResponseWriter, r *http.Request) {
	var sent struct {
		Number  string `json:"phone_number"`
		Channel string `json:"channel"`
	}
	if json.NewDecoder(r.Body).Decode(&sent) != nil || (sent.Channel != "sms" && sent.Channel != "whatsapp") {
		http.Error(w, "invalid request", 400)
		return
	}
	api.sends++
	if api.sends == 1 {
		w.WriteHeader(400)
		_, _ = w.Write([]byte(`{"error":{"code":"phone_number_in_use"}}`))
		return
	}
	api.number = sent.Number
	_, _ = w.Write([]byte(`{"continue_url":"https://auth.openai.com/phone-verification"}`))
}

func (api *phoneCLITestAPI) answerCode(w http.ResponseWriter, r *http.Request) {
	var submitted struct {
		Code string `json:"code"`
	}
	if json.NewDecoder(r.Body).Decode(&submitted) != nil {
		http.Error(w, "invalid request", 400)
		return
	}
	api.checks++
	if submitted.Code != "123456" {
		w.WriteHeader(401)
		_, _ = w.Write([]byte(`{"error":{"code":"wrong_phone_otp_code"}}`))
		return
	}
	_, _ = fmt.Fprintf(w, `{"continue_url":%q}`, api.callback)
}

func TestPhonePromptKeepsDeliveryChoiceWhenChangingNumber(t *testing.T) {
	prompt := &phonePrompter{reader: bufio.NewReader(strings.NewReader("change\n2025550125\n\n")), output: io.Discard, country: "US"}
	state := &auth.PhoneChallenge{Countries: auth.PhoneCountries(), Channel: auth.PhoneWhatsApp, Channels: []auth.PhoneChannel{auth.PhoneSMS, auth.PhoneWhatsApp}}
	_, err := prompt.Prompt(&auth.Challenge{Kind: auth.ChallengePhoneOTP, Phone: state, AcceptedInputs: []auth.ChallengeInput{auth.InputChangePhone}})
	if err != nil {
		t.Fatal(err)
	}
	response, err := prompt.Prompt(&auth.Challenge{Kind: auth.ChallengePhone, Phone: state})
	if err != nil || response.PhoneChannel != auth.PhoneWhatsApp {
		t.Fatal("changing the number lost the chosen delivery method")
	}
}

func TestPhonePromptCancelsWithoutSubmitting(t *testing.T) {
	prompt := &phonePrompter{reader: bufio.NewReader(strings.NewReader("cancel\n")), output: io.Discard}
	_, err := prompt.Prompt(&auth.Challenge{Kind: auth.ChallengePhone, Phone: &auth.PhoneChallenge{Countries: auth.PhoneCountries()}})
	if err == nil || !strings.Contains(err.Error(), "cancelled") {
		t.Fatal("phone prompt did not cancel")
	}
}
