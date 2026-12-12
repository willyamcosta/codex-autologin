package auth

import "time"

type PhoneChannel string

const (
	PhoneSMS      PhoneChannel = "sms"
	PhoneWhatsApp PhoneChannel = "whatsapp"
)

type PhoneCountry struct {
	Code        string
	Name        string
	CallingCode int
	Channels    []PhoneChannel
}

type PhoneChallenge struct {
	Countries []PhoneCountry
	Number    string
	Channel   PhoneChannel
	Channels  []PhoneChannel
	Message   string
	RetryAt   time.Time
}

type phoneVerificationState struct {
	PhoneChallenge
	canChangeNumber bool
}
