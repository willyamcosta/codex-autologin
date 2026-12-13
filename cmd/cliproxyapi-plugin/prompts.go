package main

import "strings"

const outputTailLimit = 8192

// detectPrompt maps the helper's terminal prompts (see cmd/codex-autologin) to prompt types.
func detectPrompt(output, email string) string {
	lastLine := output[strings.LastIndex(output, "\n")+1:]
	switch {
	case strings.HasSuffix(output, "Email: "):
		return "email"
	case strings.HasSuffix(output, "New OpenAI password: "):
		return "new_password"
	case strings.HasSuffix(output, "Emailed code (blank to resend): "):
		return "email_otp_resend"
	case strings.HasPrefix(lastLine, "Email OTP for ") && strings.HasSuffix(lastLine, "): "):
		return "email_otp"
	case strings.HasSuffix(output, "TOTP code or secret: "):
		return "totp"
	case strings.HasSuffix(output, "2FA code or secret: "):
		return "totp"
	case strings.HasPrefix(lastLine, "Country (") && strings.HasSuffix(lastLine, "): "):
		return "phone_country"
	case strings.HasPrefix(lastLine, "Phone number (") && strings.HasSuffix(lastLine, "): "):
		return "phone_number"
	case strings.HasPrefix(lastLine, "Delivery (") && strings.HasSuffix(lastLine, "]: "):
		return "phone_delivery"
	case strings.HasPrefix(lastLine, "Phone code (") && strings.HasSuffix(lastLine, "): "):
		return "phone_code"
	case strings.HasSuffix(output, "Password for "+email+": "):
		return "password"
	case strings.HasPrefix(lastLine, "Select account [") && strings.HasSuffix(lastLine, "]: "):
		return "account"
	default:
		return ""
	}
}

func classifyFailure(output string) string {
	lower := strings.ToLower(output)
	switch {
	case strings.Contains(lower, "requires a password reset"):
		return "password_reset_required"
	case strings.Contains(lower, "login completed without active session"):
		return "session_inactive"
	case strings.Contains(lower, "no workspaces in authentication session"):
		return "workspace_missing"
	case strings.Contains(lower, "http 401"), strings.Contains(lower, "http 403"):
		return "access_denied"
	case strings.Contains(lower, "http 500"), strings.Contains(lower, "http 502"),
		strings.Contains(lower, "http 503"), strings.Contains(lower, "http 504"):
		return "upstream_unavailable"
	case strings.Contains(lower, "login initiation failed"):
		return "login_start_failed"
	case strings.Contains(lower, "check saved session"), strings.Contains(lower, "check refreshed session"):
		return "session_check_failed"
	case strings.Contains(lower, "select workspace"), strings.Contains(lower, "workspace selection"):
		return "workspace_selection_failed"
	case strings.Contains(lower, "login failed: sign in:"):
		return "sign_in_failed"
	case strings.Contains(lower, "save account"), strings.Contains(lower, "could not save account"):
		return "account_store_failed"
	case strings.Contains(lower, "email otp required"), strings.Contains(lower, "email code input ended"):
		return "email_code_required"
	case strings.Contains(lower, "http 429"), strings.Contains(lower, "rate limit"):
		return "rate_limited"
	case strings.Contains(output, "password verification failed"):
		return "password_failed"
	case strings.Contains(output, "email code validation failed"):
		return "email_code_failed"
	case strings.Contains(output, "TOTP validation failed"):
		return "totp_failed"
	case strings.Contains(output, "password reset failed"):
		return "password_reset_failed"
	case strings.Contains(output, "phone verification cancelled"):
		return "phone_verification_cancelled"
	case strings.Contains(output, "phone verification input ended"):
		return "phone_verification_input_ended"
	case strings.Contains(output, "phone verification"):
		return "phone_verification_failed"
	case strings.Contains(output, "not found in"):
		return "workspace_not_found"
	case strings.Contains(output, "context deadline exceeded"), strings.Contains(output, "i/o timeout"):
		return "network_timeout"
	case strings.Contains(output, "session was rejected"), strings.Contains(output, "invalid_grant"):
		return "session_rejected"
	case strings.Contains(output, "unsupported challenge"):
		return "unsupported_challenge"
	case strings.Contains(output, "login initiation failed"), strings.Contains(output, "login failed"):
		return "login_failed"
	default:
		return "helper_failed"
	}
}

func extractRecoveryCodes(output string) string {
	const marker = "Recovery codes: "
	index := strings.LastIndex(output, marker)
	if index < 0 {
		return ""
	}
	line, _, complete := strings.Cut(output[index+len(marker):], "\n")
	if !complete {
		return ""
	}
	return strings.TrimSpace(line)
}

func splitRecoveryCodes(codes string) []string {
	return strings.Split(codes, ", ")
}

func validAnswer(value string, allowEmpty bool) bool {
	if len(value) > 512 || value == "" && !allowEmpty {
		return false
	}
	return !containsControl(value)
}

func containsControl(value string) bool {
	for _, character := range value {
		if character < 0x20 || character == 0x7f {
			return true
		}
	}
	return false
}

func tailOutput(output string) string {
	if len(output) <= outputTailLimit {
		return output
	}
	return output[len(output)-outputTailLimit:]
}
