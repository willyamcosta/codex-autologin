package auth

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"
)

func phoneLandingKind(target *url.URL, origin string) continuationKind {
	if target == nil || !sameOrigin(target.String(), origin) {
		return continuationUnsupported
	}
	switch strings.TrimSuffix(target.Path, "/") {
	case "/add-phone":
		return continuationPhone
	case "/phone-verification", "/phone-otp/select-channel":
		return continuationPhoneOTP
	default:
		return continuationUnsupported
	}
}

func (f *Flow) beginPhoneVerification(ctx context.Context, landing continuationLanding) (Outcome, error) {
	state, err := f.protocol.fetchClientAuthSession(ctx, landing.url.String())
	if err != nil {
		return Outcome{}, err
	}
	f.phone = &phoneVerificationState{PhoneChallenge: PhoneChallenge{Countries: phoneOptionsFromPage(landing.body, state.MultiChannelAllowed), Channels: []PhoneChannel{PhoneSMS, PhoneWhatsApp}}}
	f.phone.canChangeNumber = landing.kind == continuationPhone || state.SetPhoneNumber != ""
	f.phone.Number = state.SetPhoneNumber
	if f.phone.Number == "" {
		f.phone.Number = state.PhoneNumber
	}
	f.phone.Channel = state.SetPhoneVerificationChannel
	if f.phone.Channel == "" {
		f.phone.Channel = state.PhoneVerificationChannel
	}
	if _, region, err := NormalizePhoneNumber(f.phone.Number, ""); err == nil {
		f.phone.Channels = f.phoneCountryChannels(region)
	}
	if landing.kind == continuationPhone {
		return f.phoneOutcome(ChallengePhone, ""), nil
	}
	return f.phoneOutcome(ChallengePhoneOTP, "Enter the code sent to your phone, or choose an action."), nil
}

func (f *Flow) phoneOutcome(kind ChallengeKind, message string) Outcome {
	out := f.await(kind, InputPhone, f.protocol.endpoints.Auth+"/add-phone")
	out.Challenge.AcceptedInputs = []ChallengeInput{InputPhone, InputPhoneChannel}
	if kind == ChallengePhoneOTP {
		out.Challenge.AcceptedInputs = []ChallengeInput{InputCode, InputResend, InputPhoneChannel}
		if f.phone.canChangeNumber {
			out.Challenge.AcceptedInputs = append(out.Challenge.AcceptedInputs, InputChangePhone)
		}
	}
	f.phone.Message = message
	current := f.phone.PhoneChallenge
	out.Challenge.Phone = &current
	return out
}

func (f *Flow) resumePhoneVerification(ctx context.Context, response ChallengeResponse) (Outcome, error) {
	if f.phone == nil {
		return Outcome{}, errors.New("no phone verification is pending")
	}
	if response.ChangePhone {
		if !f.phone.canChangeNumber {
			return f.phoneOutcome(f.challenge.Kind, "This login requires the account's existing phone number."), nil
		}
		return f.phoneOutcome(ChallengePhone, "Enter the replacement number and choose how to receive its code."), nil
	}
	if f.challenge.Kind == ChallengePhone {
		return f.sendNewPhoneCode(ctx, response)
	}
	if response.Resend || response.PhoneChannel != "" {
		return f.resendPhoneCode(ctx, response.PhoneChannel)
	}
	return f.submitPhoneCode(ctx, strings.TrimSpace(response.Code))
}

func (f *Flow) sendNewPhoneCode(ctx context.Context, response ChallengeResponse) (Outcome, error) {
	number, country, err := NormalizePhoneNumber(response.PhoneNumber, response.PhoneCountry)
	if err != nil {
		return f.phoneOutcome(ChallengePhone, err.Error()), nil
	}
	channels := f.phoneCountryChannels(country)
	if !slices.Contains(channels, response.PhoneChannel) {
		return f.phoneOutcome(ChallengePhone, "Choose an available delivery method: SMS or WhatsApp."), nil
	}
	_, err = f.protocol.phoneAction(ctx, "add-phone/send", "", phoneSendRequest{Number: number, Channel: response.PhoneChannel})
	if err != nil {
		return f.phoneFailure(err, ChallengePhone)
	}
	f.phone.Number, f.phone.Channel, f.phone.Channels = number, response.PhoneChannel, channels
	f.phone.RetryAt = time.Time{}
	return f.phoneOutcome(ChallengePhoneOTP, "Code sent via "+phoneChannelName(f.phone.Channel)+"."), nil
}

func (f *Flow) phoneCountryChannels(country string) []PhoneChannel {
	for _, supported := range f.phone.Countries {
		if supported.Code == country {
			return supported.Channels
		}
	}
	return nil
}

func (f *Flow) resendPhoneCode(ctx context.Context, channel PhoneChannel) (Outcome, error) {
	if time.Now().Before(f.phone.RetryAt) {
		return f.phoneOutcome(ChallengePhoneOTP, "Wait for the resend cooldown, or change the number."), nil
	}
	path, sentinelFlow := "phone-otp/resend", "send_phone_otp"
	payload := phoneSendRequest{}
	if channel != "" {
		if !slices.Contains(f.phone.Channels, channel) {
			return f.phoneOutcome(ChallengePhoneOTP, "This delivery method is not available. Choose another method."), nil
		}
		path, payload.Channel = "phone-otp/send", channel
	}
	_, err := f.protocol.phoneAction(ctx, path, sentinelFlow, payload)
	if err != nil {
		return f.phoneFailure(err, ChallengePhoneOTP)
	}
	if channel != "" {
		f.phone.Channel = channel
	}
	f.phone.RetryAt = time.Time{}
	return f.phoneOutcome(ChallengePhoneOTP, "New code sent via "+phoneChannelName(f.phone.Channel)+"."), nil
}

func (f *Flow) submitPhoneCode(ctx context.Context, code string) (Outcome, error) {
	if len(code) != 6 || strings.Trim(code, "0123456789") != "" {
		return f.phoneOutcome(ChallengePhoneOTP, "Enter the 6-digit phone code, or choose an action."), nil
	}
	next, err := f.protocol.phoneAction(ctx, "phone-otp/validate", "verify_phone_otp", phoneSendRequest{Code: code})
	if err != nil {
		return f.phoneFailure(err, ChallengePhoneOTP)
	}
	if next == "" {
		return f.phoneOutcome(ChallengePhoneOTP, "OpenAI did not return the next login step. Retry the code or resend."), nil
	}
	return f.completeLoginAndAuthorize(ctx, next)
}

func (f *Flow) phoneFailure(err error, kind ChallengeKind) (Outcome, error) {
	var failure *PhoneVerificationError
	if errors.As(err, &failure) {
		if failure.SessionEnded {
			f.terminal = true
			return Outcome{}, err
		}
		if failure.RetryAt.After(f.phone.RetryAt) {
			f.phone.RetryAt = failure.RetryAt
		}
	}
	return f.phoneOutcome(kind, err.Error()), nil
}

func phoneChannelName(channel PhoneChannel) string {
	if channel == PhoneWhatsApp {
		return "WhatsApp"
	}
	if channel == PhoneSMS {
		return "SMS"
	}
	return fmt.Sprint(channel)
}
