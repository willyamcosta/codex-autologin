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
