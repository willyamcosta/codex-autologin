package main

import (
	"fmt"
	"io"
	"strings"

	"codex-autologin/internal/auth"
)

func (p *phonePrompter) promptCountry(countries []auth.PhoneCountry) error {
	for {
		value, err := p.read("Country (name/code, 'list', or +international number; 'cancel' stops): ", false)
		if err != nil {
			return err
		}
		if strings.HasPrefix(value, "+") {
			p.number, p.country, err = auth.NormalizePhoneNumber(value, "")
			if err == nil && len(phoneCountryChoices(countries, p.country)) > 0 {
				return nil
			}
			_, _ = fmt.Fprintln(p.output, "Enter a valid number in an available country.")
			p.country, p.number = "", ""
			continue
		}
		matches := matchingPhoneCountries(countries, value)
		if len(matches) == 1 {
			p.country = matches[0].Code
			return nil
		}
		printPhoneCountries(p.output, matches)
	}
}

func (p *phonePrompter) readPhoneNumber(countries []auth.PhoneCountry) error {
	for {
		label := "Phone number ('country' changes country): "
		if p.number != "" {
			label = "Phone number (blank keeps previous; 'country' changes country): "
		}
		value, err := p.read(label, true)
		if err != nil {
			return err
		}
		if value == "" && p.number != "" {
			return nil
		}
		if strings.EqualFold(value, "country") {
			p.country, p.number = "", ""
			if err = p.promptCountry(countries); err != nil {
				return err
			}
			if p.number != "" {
				return nil
			}
			continue
		}
		number, region, err := auth.NormalizePhoneNumber(value, p.country)
		if err == nil && len(phoneCountryChoices(countries, region)) > 0 {
			p.number, p.country = number, region
			return nil
		}
		_, _ = fmt.Fprintln(p.output, "Enter a valid number in an available country.")
	}
}

func printPhoneCountries(output io.Writer, countries []auth.PhoneCountry) {
	if len(countries) == 0 {
		_, _ = fmt.Fprintln(output, "No matching country. Enter 'list' to see all countries.")
		return
	}
	for _, country := range countries {
		_, _ = fmt.Fprintf(output, "%s  %s (+%d)\n", country.Code, country.Name, country.CallingCode)
	}
}

func matchingPhoneCountries(countries []auth.PhoneCountry, query string) []auth.PhoneCountry {
	query = strings.ToLower(strings.TrimSpace(query))
	if query == "list" || query == "" {
		return countries
	}
	for _, country := range countries {
		if strings.EqualFold(country.Code, query) || strings.EqualFold(country.Name, query) {
			return []auth.PhoneCountry{country}
		}
	}
	var matches []auth.PhoneCountry
	for _, country := range countries {
		if strings.Contains(strings.ToLower(country.Name), query) {
			matches = append(matches, country)
		}
	}
	return matches
}
