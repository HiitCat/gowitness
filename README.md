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
> **Fork of [sensepost/gowitness](https://github.com/sensepost/gowitness)** (v3.2.2) that adds a login, API keys, an MCP server and integrations to the report server. Scanning works like upstream.

## what this fork adds

- **Login**: a single user, `gowitness`. A random password is printed once in the logs on first start.
- **Settings tab**: change the password, manage API keys, turn API authentication off.
- **MCP tab**: an [MCP](https://modelcontextprotocol.io) server on `/mcp`, so that an LLM can search the results, look at the screenshots and start scans (URLs, CIDRs, nmap or Nessus exports). It has its own keys and every tool can be turned off. See **[MCP.md](MCP.md)**.
- **Integrations tab**: services that feed gowitness on their own, each with its own key, its state shown live and a **Sync now** button. For example **[gowitness-redamon-integration](https://github.com/HiitCat/gowitness-redamon-integration)** captures the web services that [RedAmon](https://www.redamon.org) finds. See **[INTEGRATIONS.md](INTEGRATIONS.md)**.
- **Activity tab**: live view of what the server does: scans running and waiting with their progress and time left (and a button to cancel them), the state of the integrations, and a journal of scans and syncs since the server started.
- **Labels**: scans from the MCP server and from integrations tag their results (an engagement, a project), to filter them later.
- **Hardening**: CSRF protection, no wildcard CORS, keys cannot change settings. The API docs (`/swagger`) stay public.

<table>
  <tr>
    <td width="50%"><img src="images/fork-login.png" alt="Login page"><p align="center"><sub>Login</sub></p></td>
    <td width="50%"><img src="images/fork-settings.png" alt="Settings tab with API keys and API authentication"><p align="center"><sub>Settings: API keys and API authentication</sub></p></td>
  </tr>
  <tr>
    <td width="50%"><img src="images/fork-mcp.png" alt="MCP tab with the server switch and MCP keys"><p align="center"><sub>MCP: server switch and MCP keys</sub></p></td>
    <td width="50%"><img src="images/fork-mcp-tools.png" alt="MCP tools that can be turned on or off"><p align="center"><sub>MCP: tools offered to the LLM</sub></p></td>
  </tr>
  <tr>
    <td width="50%"><img src="images/fork-integrations.png" alt="Integrations tab with the RedAmon integration scanning during a recon"><p align="center"><sub>Integrations: RedAmon feeding gowitness during a recon</sub></p></td>
    <td width="50%"><img src="images/fork-activity.png" alt="Activity tab with scans in progress, their progress and time left"><p align="center"><sub>Activity: scans in progress, integrations, journal</sub></p></td>
  </tr>
</table>

### quick start

`go install github.com/sensepost/gowitness@latest` installs upstream, without these changes. Build this repository instead (Go 1.26+, Chrome or Chromium for scans):

```text
git clone https://github.com/HiitCat/gowitness.git && cd gowitness
go build -o gowitness .
./gowitness report server --host 0.0.0.0
```

Sign in as `gowitness` with the password from the `generated a password` log line, then change it in **Settings**. Plain HTTP works, but prefer a TLS reverse proxy in front, and do not expose the server to the internet.

### good to know

- **Keys** go in `X-API-Key: <key>` or `Authorization: Bearer <key>`. API keys (`gw_...`) work on `/api` and `/screenshots`, MCP keys (`gwmcp_...`) only on `/mcp`, integration keys (`gwint_...`) only on `/api/integrations/self`.
- **Lost password**: `sqlite3 gowitness.sqlite3 "delete from auth_users"`, then restart to get a new one in the logs.
- **Password from the environment**: set `GOWITNESS_PASSWORD_HASH` to a bcrypt hash (`htpasswd -nBC 12 "" | tr -d ':\n'`). It wins over the database and the UI cannot change it.
- **UI changes**: the UI is prebuilt in `web/ui/dist`. After a change in `web/ui/src`, run `npm ci && npm run build` in `web/ui` before `go build`.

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
