<h1 align="center">
  <br>
    gowitness
  <br>
  <br>
</h1>

<h4 align="center">A golang, web screenshot utility using Chrome Headless.</h4>
<p align="center">
  <a href="https://twitter.com/leonjza"><img src="https://img.shields.io/badge/twitter-%40leonjza-blue.svg" alt="@leonjza" height="18"></a>
  <a href="https://github.com/sensepost/gowitness/actions/workflows/docker.yml"><img alt="Docker build & Push" src="https://github.com/sensepost/gowitness/actions/workflows/docker.yml/badge.svg"></a>
</p>
<br>

> [!IMPORTANT]
> **This is a fork of [sensepost/gowitness](https://github.com/sensepost/gowitness)** (based on v3.2.2) that adds authentication to the report server. Everything else works like upstream.

## what this fork adds

The upstream report server has no authentication: anyone who can reach it can read the results and submit URLs to screenshot. This fork protects the web UI, the API and the screenshots. The Swagger docs (`/swagger`) stay public, with an **Authorize** button to try the API with a key.

- **Single user login** (`/login`). The user is `gowitness` by default (`GOWITNESS_USER` to change it).
- **Random password on first start**, printed once in the logs. No default password.
- **Settings tab** (`/settings`), only reachable with a login session:
  - **Account**: change the password. Changing it signs out the other sessions.
  - **API keys**: create keys to call the API with the `X-API-Key` header. Keys are shown once and can be revoked.
  - **API authentication**: enabled by default. When disabled, `/api` and `/screenshots` are public, the web interface still requires a login.
- **Storage in the gowitness database**: bcrypt password hash in `auth_users`, SHA-256 of the API keys in `auth_api_keys`, settings in `auth_settings`.
- **Hardening**: CSRF protection, `Secure` / `HttpOnly` / `SameSite=Strict` session cookie, the `Access-Control-Allow-Origin: *` header is removed, API keys cannot change settings.

### build

`go install github.com/sensepost/gowitness@latest` installs upstream, without these changes. Build this repository instead (Go 1.26+, Chrome or Chromium needed for scans):

```text
git clone <this repository> && cd gowitness
go build -o gowitness .
```

The web UI is already built in `web/ui/dist`. After a change in `web/ui/src`, run `npm ci && npm run build` in `web/ui` before `go build`.

### first start

```text
gowitness report server
```

Look for `generated a password, it is shown only once` in the output, sign in, then change the password in **Settings**. The password is stored in the database: delete the database and a new one is generated.

Lost password (SQLite):

```text
sqlite3 gowitness.sqlite3 "delete from auth_users"
```

Then restart the server to get a new password in the logs. API keys are kept.

### password from the environment

To manage the password outside the UI (secrets manager, config management), set a bcrypt hash. It takes precedence over the database, and the Settings page then refuses to change it:

```text
export GOWITNESS_USER=gowitness
export GOWITNESS_PASSWORD_HASH='$2y$12$...'   # htpasswd -nBC 12 "" | tr -d ':\n'
```

### API

```text
curl -H "X-API-Key: gw_..." https://gowitness.example/api/statistics
curl -H "X-API-Key: gw_..." -H "Content-Type: application/json" \
  -d '{"urls":["https://example.com"]}' https://gowitness.example/api/submit
```

A key gives full access to the API, deletion included. If API authentication is disabled in Settings, the header is not needed.

To turn API authentication back on without the UI (SQLite):

```text
sqlite3 gowitness.sqlite3 "update auth_settings set api_auth = 1"
```

Then restart the server.

### deployment notes

- Serve it over **HTTPS** (reverse proxy with TLS). The session cookie is `Secure`, so login only works over HTTPS or on `localhost`.
- Sessions are kept in memory: restarting the server signs everyone out.
- Failed logins are slowed down (one attempt at a time, one second delay), but there is no lockout. Do not expose it to the internet.

## introduction

`gowitness` is a website screenshot utility written in Golang, that uses Chrome Headless to generate screenshots of web interfaces using the command line, with a handy report viewer to process results. Both Linux and macOS is supported, with Windows support mostly working.

## features

The main goal of `gowitness` is to take website screenshots (**and do that well!**), while optionally saving any information it gathered along the way. That said, a short list of features include:

- Take website screenshots, obviously..., but fast and accurate!
- Scan a list of URLs, CIDRs, Nmap Results, Nessus Results and more.
- Ability to grab and save data (i.e., a request log, console logs, headers, cookies, etc.)
- Write data to many formats (sqlite database, jsonlines, csv, etc.)
- An epic web-based results viewer (if you saved data to SQLite) including a fully featured API!
- And many, many more!

## quick start

There are a few ways to get gowitness, the simplest (assuming your `$GOBIN` path is in your shell `$PATH`) will be to use `go install`:

```text
go install github.com/sensepost/gowitness@latest
```

Otherwise, grab a platform specific release binary or compile from source. Then, scan your first target writing the results to a SQLite database and the screenshot to `./screenshots` with:

```text
gowitness scan single --url "https://sensepost.com" --write-db
```

There are many, *many* flags and scan types in `gowitness`. Just add `-h` anywhere and read all about it!

## documentation

For advanced installation information and other documentation, please refer to the wiki [here](https://github.com/sensepost/gowitness/wiki).

## screenshots

![gallery](images/gowitness-gallery.png)

![detail](images/gowitness-detail.png)

![terminal](images/gowitness-terminal.png)

## credits

`gowitness` would not have been possible without some of [these amazing projects](./go.mod): [chi](https://github.com/go-chi/chi), [chromedp](https://github.com/chromedp/chromedp), [go-rod](https://github.com/go-rod/rod), [cobra](https://github.com/spf13/cobra), [gorm](https://github.com/go-gorm/gorm), [glamour](https://github.com/charmbracelet/glamour), [go-nmap](https://github.com/lair-framework/go-nmap), [wappalyzergo](https://github.com/projectdiscovery/wappalyzergo), [goimagehash](https://github.com/corona10/goimagehash).

## license

`gowitness` is licensed under a [GNU General Public v3 License](https://www.gnu.org/licenses/gpl-3.0.en.html). Permissions beyond the scope of this license may be available at <http://sensepost.com/contact/>.
