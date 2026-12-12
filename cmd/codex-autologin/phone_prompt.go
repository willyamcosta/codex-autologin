package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"math"
	"os"
	"slices"
	"strings"
	"time"

	"codex-autologin/internal/auth"
)

type phonePrompter struct {
	reader        *bufio.Reader
	output        io.Writer
	terminal      *os.File
	ownedTerminal *os.File
	country       string
	number        string
	channel       auth.PhoneChannel
}

func (p *phonePrompter) Prompt(challenge *auth.Challenge) (auth.ChallengeResponse, error) {
	p.openTerminal()
	if challenge.Phone == nil {
		return auth.ChallengeResponse{}, fmt.Errorf("phone verification details are missing")
	}
	if challenge.Phone.Message != "" {
		_, _ = fmt.Fprintln(p.output, challenge.Phone.Message)
	}
	if challenge.Kind == auth.ChallengePhone {
		return p.promptNumber(challenge.Phone)
	}
	return p.promptPhoneCode(challenge)
}

func (p *phonePrompter) promptNumber(state *auth.PhoneChallenge) (auth.ChallengeResponse, error) {
	if err := p.collectPhoneNumber(state.Countries); err != nil {
		return auth.ChallengeResponse{}, err
	}
	channels := phoneCountryChoices(state.Countries, p.country)
	channel, err := p.promptPhoneChannel(channels)
	if err != nil {
		return auth.ChallengeResponse{}, err
	}
	return auth.ChallengeResponse{PhoneNumber: p.number, PhoneCountry: p.country, PhoneChannel: channel}, nil
}

func (p *phonePrompter) collectPhoneNumber(countries []auth.PhoneCountry) error {
	if p.country == "" {
		if err := p.promptCountry(countries); err != nil {
			return err
		}
		if p.number != "" {
			return nil
		}
	}
	return p.readPhoneNumber(countries)
}

func (p *phonePrompter) promptPhoneChannel(channels []auth.PhoneChannel) (auth.PhoneChannel, error) {
	if len(channels) == 0 {
		return "", fmt.Errorf("OpenAI does not offer phone delivery for this country")
	}
	if !slices.Contains(channels, p.channel) && len(channels) > 0 {
		p.channel = channels[0]
	}
	for {
		value, err := p.read(fmt.Sprintf("Delivery (%s) [%s]: ", phoneChannelChoices(channels), p.channel), false)
		if err != nil {
			return "", err
		}
		if value == "" {
			return p.channel, nil
		}
		selected := auth.PhoneChannel(strings.ToLower(value))
		if slices.Contains(channels, selected) {
			p.channel = selected
			return selected, nil
		}
		_, _ = fmt.Fprintln(p.output, "Choose one of the available delivery methods.")
	}
}

func (p *phonePrompter) promptPhoneCode(challenge *auth.Challenge) (auth.ChallengeResponse, error) {
	state := challenge.Phone
	if state.Channel != "" {
		p.channel = state.Channel
	}
	if state.Channel == "" {
		channel, err := p.promptPhoneChannel(state.Channels)
		return auth.ChallengeResponse{PhoneChannel: channel}, err
	}
	if remaining := time.Until(state.RetryAt); remaining > 0 {
		_, _ = fmt.Fprintf(p.output, "Resend available in %d seconds.\n", int(math.Ceil(remaining.Seconds())))
	}
	for {
		commands := "resend, " + phoneChannelChoices(state.Channels) + ", cancel"
		if slices.Contains(challenge.AcceptedInputs, auth.InputChangePhone) {
			commands = "resend, change, " + phoneChannelChoices(state.Channels) + ", cancel"
		}
		value, err := p.read("Phone code ("+commands+"): ", true)
		if err != nil {
			return auth.ChallengeResponse{}, err
		}
		response, valid := p.phoneCodeAction(strings.ToLower(value), challenge)
		if valid {
			return response, nil
		}
		_, _ = fmt.Fprintln(p.output, "Enter the 6-digit code or one of the listed actions.")
	}
}

func (p *phonePrompter) phoneCodeAction(value string, challenge *auth.Challenge) (auth.ChallengeResponse, bool) {
	switch value {
	case "resend":
		return auth.ChallengeResponse{Resend: true}, true
	case "change":
		if !slices.Contains(challenge.AcceptedInputs, auth.InputChangePhone) {
			return auth.ChallengeResponse{}, false
		}
		p.number = ""
		return auth.ChallengeResponse{ChangePhone: true}, true
	case "sms", "whatsapp":
		channel := auth.PhoneChannel(value)
		return auth.ChallengeResponse{PhoneChannel: channel}, slices.Contains(challenge.Phone.Channels, channel)
	default:
		return auth.ChallengeResponse{Code: value}, len(value) == 6 && strings.Trim(value, "0123456789") == ""
	}
}

func stepPhoneChallenge(ctx context.Context, flow *auth.Flow, challenge *auth.Challenge, credentials auth.Credentials, phone *phonePrompter) (auth.Outcome, auth.Credentials) {
	response, err := phone.Prompt(challenge)
	if err == nil {
		var next auth.Outcome
		next, err = flow.Resume(ctx, response)
		if err == nil {
			return next, credentials
		}
	}
	fmt.Fprintf(os.Stderr, "error: %v\n", err)
	os.Exit(1)
	return auth.Outcome{}, credentials
}

func phoneCountryChoices(countries []auth.PhoneCountry, region string) []auth.PhoneChannel {
	for _, country := range countries {
		if country.Code == region {
			return country.Channels
		}
	}
	return nil
}

func phoneChannelChoices(channels []auth.PhoneChannel) string {
	choices := make([]string, len(channels))
	for i, channel := range channels {
		choices[i] = string(channel)
	}
	return strings.Join(choices, "/")
}
