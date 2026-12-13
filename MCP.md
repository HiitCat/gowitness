# gowitness MCP server

This fork includes a [Model Context Protocol](https://modelcontextprotocol.io) server, so that an LLM client (Claude Code, Claude Desktop, Cursor, VS Code, n8n...) can use gowitness: browse and search results, look at screenshots, and capture new URLs.

- Runs inside `gowitness report server`, on the same port, at **`/mcp`**.
- Transport: **Streamable HTTP** (protocol versions `2025-11-25`, `2025-06-18`, `2025-03-26` and `2024-11-05`).
- Authentication: **MCP keys**, created in the MCP tab. They only work on `/mcp`, and API keys do not work on `/mcp`.
- **Disabled by default**, enabled from the **MCP** tab, where each tool can be turned on or off.

## enable it

1. Start the report server: `gowitness report server`.
2. Sign in, open the **MCP** tab and click **Enable MCP server**.
3. In **MCP keys**, create a key for your client.
4. In **Tools**, uncheck what the LLM should not use, then **Save tools**.

The **MCP** tab shows the endpoint URL and ready to copy client configurations.

## connect a client

Replace `https://gowitness.example` with your server and `gwmcp_YOUR_KEY` with an MCP key. The key can be sent as `X-API-Key: gwmcp_...` or `Authorization: Bearer gwmcp_...`.

### Claude Code

```text
claude mcp add --transport http gowitness https://gowitness.example/mcp --header "X-API-Key: gwmcp_YOUR_KEY"
```

Check with `claude mcp list`, or `/mcp` inside Claude Code.

### clients with Streamable HTTP support

Most recent clients (Cursor, VS Code, Windsurf...) take a URL and headers directly. The exact format depends on the client, for example VS Code (`.vscode/mcp.json`):

```json
{
  "servers": {
    "gowitness": {
      "type": "http",
      "url": "https://gowitness.example/mcp",
      "headers": { "X-API-Key": "gwmcp_YOUR_KEY" }
    }
  }
}
```

### Claude Desktop and other stdio only clients

Use [`mcp-remote`](https://www.npmjs.com/package/mcp-remote) (needs Node.js) as a bridge, in `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "gowitness": {
      "command": "npx",
      "args": ["-y", "mcp-remote", "https://gowitness.example/mcp", "--header", "Authorization:${GOWITNESS_AUTH}"],
      "env": { "GOWITNESS_AUTH": "Bearer gwmcp_YOUR_KEY" }
    }
  }
}
```

The header goes through an environment variable because some clients break arguments that contain spaces.

### self-signed certificate

Node based clients (`mcp-remote`, most desktop apps) refuse a self-signed certificate. Give them your CA with `NODE_EXTRA_CA_CERTS=/path/to/ca.pem` (in `env` above), rather than turning certificate checks off.

## tools

| tool | what it does | default |
|---|---|---|
| `get_statistics` | Database and server overview: results (and failed ones), first and last capture, results per HTTP status code, logs, size, labels, version, running and waiting scans, scan limits. | on |
| `list_results` | Results newest first, filtered by label, status codes, technologies or failure, with pagination. Can group visually similar pages. | on |
| `search_results` | Search with the web UI syntax: free text, `title:`, `body:`, `tech:`, `header:`, `p:` (perception hash). | on |
| `get_result` | Everything recorded for a result: URLs, status, title, technologies, labels, headers, cookies, TLS certificate, perception hash. HTML body, network requests and console messages on request. | on |
| `get_screenshot` | The screenshot of a result, returned as an image the LLM can see. | on |
| `list_technologies` | All technologies detected across the results. | on |
| `screenshot_url` | Capture one URL now and return its details and screenshot. Stored only with `save`, with an optional label. | on |
| `start_scan` | Scan in the background: URLs, CIDRs with ports, an nmap XML report or a Nessus export, with an optional label. Returns a `scan_id`. | on |
| `scan_status` | Progress of the scans (waiting, running or done, results stored) and the ids of their results, including the scans of [integrations](INTEGRATIONS.md). | on |
| `delete_result` | Permanently delete a result. | **off** |

Tools carry the standard MCP annotations (`readOnlyHint`, `destructiveHint`, `openWorldHint`...), so clients can ask for confirmation before a tool that browses URLs or deletes data. Every argument is described in the tool's input schema.

### arguments

- **`list_results`**: `page` (from 1), `limit` (1 to 100, default 25), `status_codes` (e.g. `[200, 401]`), `technologies` (exact names from `list_technologies`), `failed` (`true` only failed captures, `false` only successful ones, omitted both), `label`, `group_by_perception`.
- **`search_results`**: `query` (required), `limit` (1 to 500, default 50). Quote values with spaces: `title:"sign in"`.
- **`get_result`**: `id` (required), `include_html`, `html_max_chars` (default 20000), `include_network`, `include_console`, `max_log_entries` (default 100).
- **`get_screenshot`**: `id` (required), `max_width` (default 1568, `0` for the original size).
- **`screenshot_url`**: `url` (required), `save` (default false), `label` (with `save`), `include_screenshot` (default true), `max_width`, `options`.
- **`start_scan`**: at least one of `urls`, `cidrs` (with `ports`, default `[80, 443]`), `nmap_xml`, `nessus_xml`; `nmap_all_ports`, `hostnames`, `label`, `options`.
- **`scan_status`**: `scan_id`, or nothing to list the recent scans.
- **`delete_result`**: `id` (required).

`options` sets the browser: `window_x`, `window_y`, `full_page`, `format` (`jpeg` or `png`), `timeout`, `delay` (seconds), `user_agent`, `headers` (e.g. `["Authorization: Bearer xxx"]`), `proxy` (`http://`, `https://`, `socks4://` or `socks5://`, e.g. Burp), and for `start_scan` `threads` (1 to 20, default 6).

### scans

- **CIDRs**: port 80 is probed in `http`, 443 in `https`, other ports in both. A single IP works too. Largest network: a /16.
- **nmap**: open ports that nmap identified as a web service (`http`, `https`, `http-proxy`, `http-alt`...), in `http` and `https`. `nmap_all_ports` uses every open port. Use `-sV` so that nmap names the services.
- **Nessus**: the web servers found by the *Service Detection* plugin, the same filter as `gowitness scan nessus`.
- Up to 4096 URLs per scan, duplicates removed. Unreachable targets are not stored, so `results_stored` can stay lower than `targets`.
- Two scans run at once, each with its own Chrome. Up to 20 more wait in a queue (`queued` in `scan_status`), beyond that `start_scan` is refused until some are done. The queue is shared with the [integrations](INTEGRATIONS.md).
- `scan_status` gives `progress`, the URLs handed to the browser so far. A scan cancelled from the **Activity** tab is `done` with `cancelled: true`.
- Scans are tracked in memory: `scan_status` forgets them when the server restarts, their results stay in the database.

### labels

A label (up to 128 characters, e.g. the engagement name) tags the results that a scan stores. `list_results` filters on it, `get_result` shows it and `get_statistics` lists every label with its number of results. Integrations label their results too: `redamon:acme` for the RedAmon project *acme*, for example. Results stored before this feature, or by the CLI, have no label.

### screenshots

Images are scaled down to 1568 pixels wide by default, a good size for vision models, and full-page captures taller than 8000 pixels are cropped to the top. Changed images are sent as JPEG.

### not included, on purpose

Other gowitness MCP servers wrap the command line. This one runs inside the report server, so some of their tools are not needed or are left out:

- **Run any gowitness command**, help and command list: covered by the tools above, and arbitrary flags can write files anywhere the server can.
- **Workspace files** (read, write, list): scans take URLs, CIDRs and exports directly, results are in the database.
- **Raw SQL** (`db_query`, `db_schema`): the database also holds the password hash, the key hashes and the settings. The structured tools and the search cover the usual questions.
- **Screenshots by file name**: every capture made through the server is a result with an id.

## example prompts

- *Give me an overview of the gowitness results, then list the pages that answer 401 or 403.*
- *Find the login pages (title, body or screenshot), look at their screenshots and tell me which products they belong to.*
- *Group the results by visual similarity and show me one screenshot per group.*
- *Which hosts run Jenkins, Grafana or Tomcat? Check their screenshots for default installs.*
- *Screenshot https://intranet.example and tell me what it is.*
- *Scan this list of URLs, follow the scan, then summarise what you found.*
- *Scan 10.0.0.0/24 on ports 80, 443, 8080 and 8443 through my Burp proxy on http://127.0.0.1:8080.*
- *Here is my nmap report: screenshot every web service in it and tell me which ones look interesting.*
- *Which labels exist? Show me the login pages among the results labelled `redamon:acme`.*

## security

- **An MCP key can use every enabled tool**, and nothing else: it does not work on the REST API, and API keys do not work on `/mcp`. Give each client its own key, and revoke keys you no longer use.
- **`screenshot_url` and `start_scan` make the gowitness server browse URLs chosen by the LLM**, including internal addresses that the server can reach. Turn them off if the LLM should only read existing results.
- **Scanned pages are untrusted input.** Titles, HTML, headers and console messages are returned to the LLM and can contain prompt injection. Keep `delete_result` off unless you need it, and prefer clients that ask before running tools.
- **If API authentication is disabled** in Settings, `/mcp` is public like the rest of the API.
- Tool calls are logged by the server (`MCP tool call`, with the arguments).

## troubleshooting

| symptom | cause |
|---|---|
| `404 MCP server is disabled` | Enable it in the MCP tab. |
| `401 unauthorized` | Missing or revoked key, an API key used instead of an MCP key, or header not sent by the client. |
| `403` | The request has a browser `Origin` or `Sec-Fetch-Site` from another site (CSRF protection). Use a non-browser client, or a proxy mode. |
| a tool is missing | It is unchecked in the MCP tab, or the client cached the old list: reconnect it. |
| `screenshot_url` fails, or a scan stores nothing | Chrome or Chromium is not installed on the gowitness server, or the targets are not reachable from it. |

## protocol notes

- Stateless: no session id, every request is independent.
- `POST /mcp` only, up to 16 MB per request (for nmap and Nessus exports). Responses are plain JSON, without SSE streams. `GET` and `DELETE` answer `405`.
- Supported methods: `initialize`, `ping`, `tools/list`, `tools/call`. Notifications are accepted and ignored. JSON-RPC batches are accepted.
- Tool errors come back as results with `isError: true`, so the LLM can read them and adjust.
- Most tools call the same handlers as the REST API (`/api`), see `/swagger` for the API itself. Scans and `list_results` use gowitness directly, for scan tracking, CIDR and export support, and the failure filter.
