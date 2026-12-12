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
> **Fork of [sensepost/gowitness](https://github.com/sensepost/gowitness)** (based on v3.2.2) that adds authentication, API keys and an MCP server to the report server. Scanning works like upstream.

## what this fork adds

| | |
|---|---|
| **Login** | Single user, `gowitness` by default (`GOWITNESS_USER`). A random password is printed once in the logs on first start. |
| **Settings tab** | Change the password, manage **API keys** (`gw_...`), turn API authentication off. |
| **MCP tab** | MCP server on `/mcp` so that LLM clients (Claude, Cursor, VS Code...) can search results, see screenshots and scan URLs, CIDRs or nmap / Nessus exports. Disabled by default, each of the 10 tools can be turned on or off, separate **MCP keys** (`gwmcp_...`). See **[MCP.md](MCP.md)**. |
| **Access** | The UI needs a login, `/api` and `/screenshots` an API key, `/mcp` an MCP key, sent as `X-API-Key` or `Authorization: Bearer`. `/swagger` stays public. |
| **Hardening** | CSRF protection, `HttpOnly` / `SameSite=Strict` cookie (`Secure` over HTTPS), no `Access-Control-Allow-Origin: *`, keys cannot change settings. |
| **Storage** | In the gowitness database: bcrypt password hash, SHA-256 of the keys, settings. |

### quick start

`go install github.com/sensepost/gowitness@latest` installs upstream, without these changes. Build this repository (Go 1.26+, Chrome or Chromium for scans):

```text
git clone https://github.com/HiitCat/gowitness.git && cd gowitness
go build -o gowitness .
./gowitness report server
```

Sign in with the password from `generated a password, it is shown only once` in the output, then change it in **Settings**. By default the server listens on `127.0.0.1:7171`, use `--host 0.0.0.0` to reach it from the network.

Plain HTTP works, but the password, session and keys then cross the network in clear: prefer a TLS reverse proxy that sets `X-Forwarded-Proto: https`, so that the session cookie is marked `Secure`.

```text
curl -H "X-API-Key: gw_..." https://gowitness.example/api/statistics
```

### configuration and recovery

- **Password from the environment**: `GOWITNESS_PASSWORD_HASH` (bcrypt, e.g. `htpasswd -nBC 12 "" | tr -d ':\n'`) takes precedence over the database, and the UI then refuses to change it.
- **Lost password**: `sqlite3 gowitness.sqlite3 "delete from auth_users"`, then restart to get a new one in the logs. Keys are kept.
- **API authentication left off**: `sqlite3 gowitness.sqlite3 "update auth_settings set api_auth = 1"`, then restart.
- **UI changes**: the UI is prebuilt in `web/ui/dist`. After a change in `web/ui/src`, run `npm ci && npm run build` in `web/ui` before `go build`.
- **Limits**: sessions live in memory (a restart signs everyone out), and failed logins are slowed down but never locked out. Do not expose it to the internet.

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
