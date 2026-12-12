# Add-password interaction contract

- `add` never changes an OpenAI password unless `--add-password` is present.
- With `--add-password`, the `--password` value is both the password to save and
  the password to add when the account completes a passwordless email-code login.
- If OpenAI requires a password reset during login, the command submits the new
  password only when `--add-password` is present. Without consent, it stops with
  an error that names the flag and does not claim the account was saved.
- An account that successfully authenticates with its existing password is not
  changed merely because `--add-password` was supplied.
- Password mutation starts only after authentication proves the account is
  passwordless or OpenAI explicitly requires a reset. A mutation failure leaves
  an already completed login saved and reports the failure.
- Empty, weak, reused, or rejected passwords remain errors from OpenAI; success is
  reported only after the password endpoint commits the change.

# Phone verification

- Phone verification starts only when OpenAI requires it during login.
- Choose a country by name or ISO code, list available countries, or paste a
  complete international number. No country is assumed from the machine.
- Select SMS or WhatsApp before sending. Use OpenAI's available choices when
  supplied, and report any delivery restriction returned by OpenAI.
- Say a code was sent only after OpenAI accepts the send request.
- At the code prompt, offer resend, change number, change delivery method, and
  cancel. These actions keep the same login session.
- Wrong or expired codes, used numbers, unsupported numbers, and delivery errors
  explain what happened and keep the relevant prompt open for correction.
- Honor server resend cooldowns. A failed resend never claims a new code arrived.
- Changing a number requires a new successful send before accepting its code.
- Keep the last successful delivery choice when changing numbers if it is still
  available in the replacement number's country.
- Keep numbers and codes out of logs and saved account credentials.
- Report completion only after OpenAI accepts verification and login finishes.
