package auth

import (
	"bytes"
	"encoding/json"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/net/html"
)

type phoneProviderConfig struct {
	DynamicConfigs map[string]struct {
		Value json.RawMessage `json:"value"`
	} `json:"dynamic_configs"`
}

func phoneOptionsFromPage(body []byte, multiChannel bool) []PhoneCountry {
	config := decodePhoneProviderConfig(body)
	var allowed struct {
		Codes *[]string `json:"countryCodes"`
	}
	_ = json.Unmarshal(config.value("login_web_supported_phone_country_codes"), &allowed)
	var multiple map[string][]PhoneChannel
	_ = json.Unmarshal(config.value("phone-verification-regions-multi-channel-v2"), &multiple)
	var single map[PhoneChannel][]string
	_ = json.Unmarshal(config.value("phone-verification-sms-regions-by-verification-channel"), &single)
	var countries []PhoneCountry
	for _, country := range PhoneCountries() {
		if allowed.Codes != nil && !slices.Contains(*allowed.Codes, country.Code) {
			continue
		}
		country.Channels = providerPhoneChannels(country.Code, multiChannel, multiple, single)
		countries = append(countries, country)
	}
	return countries
}

func providerPhoneChannels(country string, multiChannel bool, multiple map[string][]PhoneChannel, single map[PhoneChannel][]string) []PhoneChannel {
	if multiChannel && len(multiple[country]) > 0 {
		return slices.DeleteFunc(slices.Clone(multiple[country]), func(channel PhoneChannel) bool { return channel != PhoneSMS && channel != PhoneWhatsApp })
	}
	if single == nil {
		return []PhoneChannel{PhoneSMS, PhoneWhatsApp}
	}
	if slices.Contains(single[PhoneSMS], country) {
		return []PhoneChannel{PhoneSMS}
	}
	if slices.Contains(single[PhoneWhatsApp], country) {
		return []PhoneChannel{PhoneWhatsApp}
	}
	return []PhoneChannel{PhoneSMS}
}

func (config phoneProviderConfig) value(name string) json.RawMessage {
	var hash uint32
	for _, char := range name {
		hash = hash*31 + uint32(char)
	}
	return config.DynamicConfigs[strconv.FormatUint(uint64(hash), 10)].Value
}

func decodePhoneProviderConfig(body []byte) phoneProviderConfig {
	var page struct {
		Statsig json.RawMessage `json:"statsigClientInitData"`
	}
	if json.Unmarshal(phoneBootstrapScript(body), &page) != nil {
		return phoneProviderConfig{}
	}
	var statsig struct {
		Bootstrap json.RawMessage `json:"bootstrap"`
	}
	if json.Unmarshal(phoneConfigObject(page.Statsig), &statsig) != nil {
		return phoneProviderConfig{}
	}
	var config phoneProviderConfig
	_ = json.Unmarshal(phoneConfigObject(statsig.Bootstrap), &config)
	return config
}

func phoneConfigObject(raw json.RawMessage) json.RawMessage {
	for range 3 {
		if !strings.HasPrefix(strings.TrimSpace(string(raw)), "\"") {
			return raw
		}
		var text string
		if json.Unmarshal(raw, &text) != nil {
			return nil
		}
		raw = json.RawMessage(text)
	}
	return raw
}

func phoneBootstrapScript(body []byte) []byte {
	tokens := html.NewTokenizer(bytes.NewReader(body))
	for {
		switch tokens.Next() {
		case html.ErrorToken:
			return nil
		case html.StartTagToken:
			tag := tokens.Token()
			if tag.Data != "script" {
				continue
			}
			for _, attribute := range tag.Attr {
				if attribute.Key == "id" && attribute.Val == "bootstrap-inert-script" && tokens.Next() == html.TextToken {
					return bytes.Clone(tokens.Text())
				}
			}
		}
	}
}
