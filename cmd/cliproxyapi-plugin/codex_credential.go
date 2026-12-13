package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
)

const defaultPlanType = "free"

type idTokenClaims struct {
	Email string `json:"email"`
	Auth  struct {
		AccountID string `json:"chatgpt_account_id"`
		PlanType  string `json:"chatgpt_plan_type"`
	} `json:"https://api.openai.com/auth"`
}

// codexCredential matches CLIProxyAPI's Codex auth file so the built-in provider loads and refreshes it.
type codexCredential struct {
	IDToken      string `json:"id_token"`
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	AccountID    string `json:"account_id"`
	LastRefresh  string `json:"last_refresh"`
	Email        string `json:"email"`
	Type         string `json:"type"`
	Expire       string `json:"expired"`
	PlanType     string `json:"plan_type,omitempty"`
}

type hostAuthSaveRequest struct {
	Name string          `json:"name"`
	JSON json.RawMessage `json:"json"`
}

type hostAuthSaveResponse struct {
	Name string `json:"name"`
}

type hostAuthGetResponse struct {
	Name string          `json:"name"`
	JSON json.RawMessage `json:"json"`
}

var errSignedInAccountMismatch = errors.New("signed-in account does not match the requested account or workspace")
var errCredentialTargetMismatch = errors.New("target credential does not match the signed-in account or workspace")

func buildCodexCredential(tokens codexTokens, now time.Time) (string, codexCredential, error) {
	claims, err := parseIDToken(tokens.IDToken)
	if err != nil {
		return "", codexCredential{}, err
	}
	plan := claims.Auth.PlanType
	if plan == "" {
		plan = defaultPlanType
	}
	credential := codexCredential{
		IDToken: tokens.IDToken, AccessToken: tokens.AccessToken, RefreshToken: tokens.RefreshToken,
		AccountID: claims.Auth.AccountID, Email: claims.Email, Type: "codex", PlanType: plan,
		LastRefresh: now.Format(time.RFC3339),
		Expire:      now.Add(time.Duration(tokens.ExpiresIn) * time.Second).Format(time.RFC3339),
	}
	return credentialFileName(claims.Email, plan, claims.Auth.AccountID), credential, nil
}

func parseIDToken(token string) (idTokenClaims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return idTokenClaims{}, errors.New("invalid id token")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return idTokenClaims{}, fmt.Errorf("decode id token: %w", err)
	}
	var claims idTokenClaims
	if err = json.Unmarshal(payload, &claims); err != nil || claims.Email == "" {
		return idTokenClaims{}, errors.New("id token has no email")
	}
	return claims, nil
}

// credentialFileName mirrors CLIProxyAPI's codex.CredentialFileName so a re-login replaces the same file.
func credentialFileName(email, plan, accountID string) string {
	plan = normalizePlan(plan)
	if accountID == "" {
		return fmt.Sprintf("codex-%s-%s.json", email, plan)
	}
	digest := sha256.Sum256([]byte(accountID))
	return fmt.Sprintf("codex-%s-%s-%s.json", hex.EncodeToString(digest[:])[:8], email, plan)
}

func normalizePlan(plan string) string {
	parts := strings.FieldsFunc(plan, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) })
	for index, part := range parts {
		parts[index] = strings.ToLower(part)
	}
	return strings.Join(parts, "-")
}

func saveCodexCredentialForTarget(tokens codexTokens, email, workspace, authIndex string) (string, error) {
	name, credential, err := buildCodexCredential(tokens, time.Now().UTC())
	if err != nil {
		return "", err
	}
	if !strings.EqualFold(credential.Email, email) || workspace != "" && credential.AccountID != workspace {
		return "", errSignedInAccountMismatch
	}
	payload, err := json.Marshal(credential)
	if err != nil {
		return "", err
	}
	if authIndex != "" {
		name, payload, err = targetCredentialForSave(authIndex, credential)
		if err != nil {
			return "", err
		}
	}
	raw, err := callHost("host.auth.save", hostAuthSaveRequest{Name: name, JSON: payload})
	if err != nil {
		return "", fmt.Errorf("save credential: %w", err)
	}
	var saved hostAuthSaveResponse
	if err = json.Unmarshal(raw, &saved); err != nil || saved.Name == "" {
		return name, nil
	}
	return saved.Name, nil
}

func targetCredentialForSave(authIndex string, replacement codexCredential) (string, []byte, error) {
	raw, err := callHost("host.auth.get", map[string]string{"auth_index": authIndex})
	if err != nil {
		return "", nil, fmt.Errorf("read target credential: %w", err)
	}
	var target hostAuthGetResponse
	if err := json.Unmarshal(raw, &target); err != nil || target.Name == "" {
		return "", nil, errors.New("invalid target credential response")
	}
	payload, err := mergeTargetCredential(target.JSON, replacement)
	if err != nil {
		return "", nil, err
	}
	return target.Name, payload, nil
}

func mergeTargetCredential(raw []byte, replacement codexCredential) ([]byte, error) {
	var existing codexCredential
	if err := json.Unmarshal(raw, &existing); err != nil || !targetMatchesCredential(existing, replacement) {
		return nil, errCredentialTargetMismatch
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return nil, err
	}
	updated, err := json.Marshal(replacement)
	if err != nil {
		return nil, err
	}
	var tokenFields map[string]json.RawMessage
	if err := json.Unmarshal(updated, &tokenFields); err != nil {
		return nil, err
	}
	for key, value := range tokenFields {
		fields[key] = value
	}
	return json.Marshal(fields)
}

func targetMatchesCredential(existing, replacement codexCredential) bool {
	if existing.Type != "codex" || !strings.EqualFold(existing.Email, replacement.Email) {
		return false
	}
	accountID := existing.AccountID
	if accountID == "" {
		claims, err := parseIDToken(existing.IDToken)
		if err != nil {
			return false
		}
		accountID = claims.Auth.AccountID
	}
	return accountID != "" && accountID == replacement.AccountID
}
