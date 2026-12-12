package auth

import (
	"errors"
	"slices"
	"strings"

	"github.com/nyaruka/phonenumbers"
	"golang.org/x/text/language"
	"golang.org/x/text/language/display"
)

func PhoneCountries() []PhoneCountry {
	countries := make([]PhoneCountry, 0, len(phonenumbers.GetSupportedRegions()))
	for region := range phonenumbers.GetSupportedRegions() {
		code, err := language.ParseRegion(region)
		if err != nil {
			continue
		}
		countries = append(countries, PhoneCountry{
			Code: region, Name: display.English.Regions().Name(code),
			CallingCode: phonenumbers.GetCountryCodeForRegion(region),
			Channels:    []PhoneChannel{PhoneSMS, PhoneWhatsApp},
		})
	}
	slices.SortFunc(countries, func(a, b PhoneCountry) int { return strings.Compare(a.Name, b.Name) })
	return countries
}

func NormalizePhoneNumber(input, country string) (string, string, error) {
	number, err := phonenumbers.Parse(strings.TrimSpace(input), strings.ToUpper(country))
	if err != nil || !phonenumbers.IsValidNumber(number) {
		return "", "", errors.New("enter a valid phone number, including its country code or chosen country")
	}
	region := phonenumbers.GetRegionCodeForNumber(number)
	return phonenumbers.Format(number, phonenumbers.E164), region, nil
}
