# codex-autologin

this is supposed to be an automation for login in codex
because it's annoying to login on codex, especially openai from nowhere
log you out or when you have multiple accounts

> [!WARNING]
>
> this trades your security for your convenience, I don't recomend using it.
>
> passwords, cookies and totp secrets are stored unencrypted, so anyone who can
> read the sessions file can use them.
> 
>
> codex-autologin can set up your 2fa/password
> store it somewhere you won't lose them!

## how it works?

you add an account (or accounts)
and codex-autologin stores the passoword, session cookies and
any totp secret you provide

it can generate 2fa codes from that secret and asks you for email otp when
openai requires it


## install

build from a clone, with go 1.27.4 or newer

```sh
go install ./cmd/codex-autologin
```

## add an account

```sh
codex-autologin add user@example.com
```

follow the password and verification prompts, or run `codex-autologin add` to
enter the email when it asks

this saves your login without offering to enable 2fa or changing your account's
2fa settings

if you already have 2fa, enter a current code or paste your existing totp secret
at the prompt

a saved secret lets it generate future codes automatically and can be base32 or
an `otpauth://` link

entering just a code verifies that login without saving a secret

run `add` again with another email to save another account

### enabling 2fa is optional

if you want codex-autologin to enable totp on your openai account, opt in
explicitly

```sh
codex-autologin add --enable-2fa user@example.com
```

after logging in, it requests a totp secret from openai, generates a code from
that secret and submits it to activate 2fa on the account

it then saves the secret for future logins and prints the recovery codes, keep
those somewhere you won't lose them

the flag is the opt-in, there is no extra yes/no prompt

without the flag, adding an account won't enroll 2fa, accounts that already use
it still need to verify normally

if enrollment fails, the command reports an error and keeps the saved login

`codex-autologin 2fa user@example.com` only generates a code from a saved
secret, it doesn't enable 2fa

### adding a password is optional

passwordless accounts can opt in to adding the password supplied to `add`:

```sh
codex-autologin add --add-password --password 'new password' user@example.com
```

the flag also allows `add` to complete a password reset when OpenAI requires
one during login. Without the flag, the command never adds or resets a password.

if the account already signs in with its password, `--add-password` does not
change it. If adding a password fails, the completed passwordless login remains
saved without recording the rejected password.

## log in to codex

once you've saved an account, it's just

```sh
BROWSER=codex-autologin codex login
```

codex passes its authorization url to codex-autologin, which completes the login
and sends the callback to codex's local listener and done, you are logged in :]

### choosing an account

one saved account is picked automatically, multiple accounts get a terminal menu

to choose one without the menu

```sh
CODEX_LOGIN_EMAIL=user@example.com BROWSER=codex-autologin codex login
```

an explicit `--email` wins over everything else, otherwise it checks
`login_hint` in the authorization url, then `CODEX_LOGIN_EMAIL`, `OPENAI_EMAIL`
or `EMAIL`, before looking at saved accounts

### passing a link yourself

leave `codex login` running in one terminal and copy the full authorization url
it prints, then run this in another terminal

```sh
codex-autologin --email user@example.com '<full authorization url>'
```

it prints the callback url to stdout and also notifies the local listener
automatically

if the tool you're logging in to wants only the authorization code, use

```sh
codex-autologin --code '<full authorization url>'
```


## managing accounts

| command                                       | what it does                                               |
| --------------------------------------------- | ---------------------------------------------------------- |
| `codex-autologin list`                        | list saved accounts                                        |
| `codex-autologin status user@example.com`     | check session health and usage, logging in again if needed |
| `codex-autologin 2fa user@example.com`        | print a current code from a saved totp secret              |
| `codex-autologin 2fa --json user@example.com` | print the code and remaining validity as json              |
| `codex-autologin delete user@example.com`     | remove the account from local storage                      |

## syncing an account to the browser

this uses a userscript and it's rough, my recommendation is to avoid it
for now

if you want to try it anyway

1. add the account with `codex-autologin add user@example.com`
2. run `codex-autologin serve user@example.com` and keep it running
3. open `http://127.0.0.1:8765/userscript.user.js` and install it in a
   userscript manager with `GM_cookie` and `GM_xmlhttpRequest` support
4. open or reload `https://chatgpt.com` so the script can apply the saved
   cookies and check the account

if your userscript manager blocks cookie access, allow it before trying again

to switch accounts, stop the server with ctrl-c, restart it with the other email
and reload chatgpt

while `serve` runs, other local users and processes can read the saved cookies

## where it saves things

the session file is `codex-autologin/sessions.json` under your os config
directory, with file mode `0600`

on linux that's usually `~/.config/codex-autologin/sessions.json`, or under
`XDG_CONFIG_HOME` if you set it

to use another file, put `--session-file <path>` before the command

run `codex-autologin --help` for the other options
