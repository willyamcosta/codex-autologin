# codex-autologin

ChatGPT account manager basically

because logging in is annoying, especially when openai can logs you out
randomly or when you have multiples accounts

> [!WARNING]
> this trades security for convenience, I don't recommend using it.
>
> passwords, cookies and totp secrets are stored unencrypted, so anyone
> who can read the sessions file can use them.
>
> codex-autologin can set up your 2fa/password, so back them up!

---

```sh
$ BROWSER=codex-autologin codex login # cool trick :D

$ codex-autologin
Usage: codex-autologin [options] [auth_url]
       codex-autologin <command> [args]

Options:
  -u, --url <url>          Codex / OpenAI OAuth authorize URL
  -e, --email <email>      Account email address
  -p, --password <pass>    Account password
  -t, --totp-secret <sec>  Account TOTP secret or otpauth URI
      --otp <code>         Email OTP code or 2FA code override
  -w, --workspace <ws>     Workspace ID, kind (personal/team), or name
      --session-file <f>   Custom path for sessions.json
      --no-cache           Bypass cached sessions and force fresh login
      --code               Print only authorization code to stdout
      --raw                Print raw callback URL to stdout
      --json               Output auth response as structured JSON
      --proxy <url>        HTTP/HTTPS proxy URL
  -k, --insecure           Skip TLS verification
      --ca-cert <file>     Path to custom CA certificate PEM file
  -h, --help               Show this help message

Commands:
  add [flags] [email]      Save an account; can opt in to password or TOTP setup
  list                     List stored accounts
  delete [email]           Remove an account from storage
  status [email]           Check session cookie health, test login, and
                           show usage
  2fa [flags] [email]      Generate a 2FA TOTP code for a stored account
                           (alias: totp)
  ```

## install

build from a clone with go 1.27.4 or newer

```sh
go install ./cmd/codex-autologin
```

## adding an account

run `codex-autologin add [email]` (omit the email to be prompted) and
follow the password and verification prompts

run `add` again with another email to save another account

by default, `add` never changes your 2fa or password settings

if you already have 2fa, enter a current code (verifies once without
saving a secret) or paste your totp secret (base32 or `otpauth://`)
to generate future codes automatically

### phone verification

when openai requires a phone number, choose a country by name or code,
enter `list` to see available countries, or paste a number with its
international `+` prefix

choose sms or whatsapp from the available delivery methods

at the phone-code prompt, use `resend`, `change`, `sms`, `whatsapp`, or
`cancel`; rejected numbers and codes keep the login open for correction

this works during both `add` and the normal codex login

### enabling 2fa

```sh
codex-autologin add --enable-2fa user@example.com
```

the flag is the opt-in, there is no extra yes/no prompt

after login, it gets a totp secret from openai, generates a code and
submits it to turn on 2fa

it saves the secret and prints the recovery codes, keep those safe

if enrollment fails, it prints an error and keeps your saved login

`codex-autologin 2fa user@example.com` only prints a code from a saved
secret, it never enables 2fa

### adding a password

```sh
codex-autologin add --add-password --password 'new password' user@example.com
```

adds a password to passwordless accounts, or finishes a password reset
when openai requires one during login

if the account already uses a password, `--add-password` leaves it
alone

if adding fails, the passwordless login stays saved without storing the
rejected password

## choosing an account

one saved account is picked automatically, multiple show a terminal menu

to skip the menu

```sh
CODEX_LOGIN_EMAIL=user@example.com BROWSER=codex-autologin codex login
```

order: `--email`, then `login_hint` in the auth url, then
`CODEX_LOGIN_EMAIL`, `OPENAI_EMAIL` or `EMAIL`, then saved accounts

### passing a link yourself

leave `codex login` running, copy the full auth url it prints, and run
this in another terminal

```sh
codex-autologin --email user@example.com '<full authorization url>'
```

it prints the callback url to stdout and notifies the local listener

if the tool only wants the auth code, use

```sh
codex-autologin --code '<full authorization url>'
```

## where it saves things

`codex-autologin/sessions.json` under your os config dir, mode `0600`

on linux that's usually `~/.config/codex-autologin/sessions.json`, or
under `XDG_CONFIG_HOME` if set

to use another file, put `--session-file <path>` before the command

## cliproxyapi plugin

the plugin adds codex-autologin account management to cliproxyapi's management api, under
`/v8/management/codex-autologin/`. it's only the backend: it runs the `codex-autologin`
executable (on `PATH`, or the `executable` plugin setting) and reads the saved accounts.

it needs two forks:

- [`fix/plugin-v8-management-routes`](https://github.com/willyamcosta/CLIProxyAPI/tree/fix/plugin-v8-management-routes)
  of willyamcosta/CLIProxyAPI, because upstream cliproxyapi doesn't serve plugin routes
  under `/v8/management`
- [`feat/codex-autologin-accounts`](https://github.com/willyamcosta/Cli-Proxy-API-Management-Center/tree/feat/codex-autologin-accounts)
  of willyamcosta/Cli-Proxy-API-Management-Center, the management panel with the codex
  accounts page. its [releases](https://github.com/willyamcosta/Cli-Proxy-API-Management-Center/releases)
  ship it as `management.html`; point cliproxyapi at them with `panel-github-repository`

```sh
go build -buildmode=c-shared -o codex-autologin.so ./cmd/cliproxyapi-plugin
install -Dm644 codex-autologin.so /path/to/cliproxyapi/plugins/codex-autologin.so
```

cliproxyapi's `config.yaml`:

```yaml
management:
  panel-github-repository: "https://github.com/willyamcosta/Cli-Proxy-API-Management-Center"
plugins:
  enabled: true
  dir: /path/to/cliproxyapi/plugins
  configs:
    codex-autologin:
      enabled: true
```
