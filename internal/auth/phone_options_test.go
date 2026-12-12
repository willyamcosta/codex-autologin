package auth

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/nyaruka/phonenumbers"
)

func TestPhoneOptionsUseProviderCountriesAndChannels(t *testing.T) {
	bootstrap := []byte(`{"dynamic_configs":{"1063781658":{"value":{"countryCodes":["GB","JP"]}},"232171259":{"value":{"GB":["whatsapp","sms"],"JP":["sms","whatsapp"]}},"2516824722":{"value":{"sms":["JP"],"whatsapp":["GB"]}}}}`)
	statsig, _ := json.Marshal(map[string]string{"bootstrap": string(bootstrap)})
	page, _ := json.Marshal(map[string]string{"statsigClientInitData": string(statsig)})
	body := []byte(`<script id="bootstrap-inert-script" type="application/json">` + string(page) + `</script>`)
	countries := phoneOptionsFromPage(body, true)
	if len(countries) != 2 {
		t.Fatal("provider country restrictions were ignored")
	}
	for _, country := range countries {
		if !slices.Contains(country.Channels, PhoneSMS) || !slices.Contains(country.Channels, PhoneWhatsApp) {
			t.Fatal("available channel choice was lost")
		}
	}
	for _, country := range phoneOptionsFromPage(body, false) {
		expected := PhoneSMS
		if country.Code == "GB" {
			expected = PhoneWhatsApp
		}
		if len(country.Channels) != 1 || country.Channels[0] != expected {
			t.Fatal("unavailable channel was offered")
		}
	}
}

func TestInternationalPhoneNumbersDoNotAssumeCountry(t *testing.T) {
	if len(PhoneCountries()) < 200 {
		t.Fatal("country list is incomplete")
	}
	for _, country := range PhoneCountries() {
		example := phonenumbers.GetExampleNumberForType(country.Code, phonenumbers.MOBILE)
		if example == nil {
			continue
		}
		number := phonenumbers.Format(example, phonenumbers.E164)
		normalized, region, err := NormalizePhoneNumber(number, "")
		if err != nil || normalized != number || region == "" {
			t.Fatalf("international example for %s was not recognized", country.Code)
		}
	}
	if _, _, err := NormalizePhoneNumber("7700900123", ""); err == nil {
		t.Fatal("country was assumed for a national number")
	}
}
