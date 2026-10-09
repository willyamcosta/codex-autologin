package session

const cookieOriginsVersion = 1

func discardLegacyCookies(accounts map[string]Session) {
	for email, account := range accounts {
		if account.CookieVersion == cookieOriginsVersion {
			continue
		}
		// Older stores merged cookies from different origins, losing their scope.
		account.CookieHeader = ""
		account.AuthCookieHeader = ""
		account.AccessToken = ""
		account.SessionToken = ""
		accounts[email] = account
	}
}
