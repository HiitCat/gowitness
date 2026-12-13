# gowitness integrations

Integrations are services that feed gowitness on their own: they find web services somewhere (an attack surface platform, a scanner, an inventory...) and have gowitness capture them. This fork gives them a small API, keys of their own and a tab to follow them.

- **Integrations tab**: add an integration, copy its key, follow its state live (version, last contact, last sync, message, counters), click **Sync now**, replace its key or delete it.
- **Integration keys** (`gwint_...`): one per integration, shown once and stored hashed. They only work on `/api/integrations/self`, never on the rest of the API or on `/mcp`, and they are required even when API authentication is disabled.
- **Labels**: the results of an integration carry a label, its name by default, so that they can be told apart and filtered (`list_results` in the [MCP server](MCP.md)).
- **Pull model**: gowitness never calls an integration. The integration reads its source, asks gowitness which URLs are new, starts scans, and keeps a long poll open to hear **Sync now**.

| integration | source |
|---|---|
| [gowitness-redamon-integration](https://github.com/HiitCat/gowitness-redamon-integration) | The web services found by [RedAmon](https://www.redamon.org) recons, through its MCP server. |

## add an integration

1. Open the **Integrations** tab, type a name under **Add an integration**, click **Add**.
2. Copy the key, shown once, or the configuration block under it:

   ```text
   GOWITNESS_URL=https://gowitness.example
   GOWITNESS_KEY=gwint_...
   ```

   Integrations read the gowitness address and their key from these two variables, by convention.
3. Configure and start the integration. Its card turns **online** as soon as it connects.

## the integration card

| status | meaning |
|---|---|
| Never connected | The key was never used. |
| Starting, Idle, Syncing, Scanning | Online, in the state the integration reports. |
| Error | Online, but the integration reports a problem: the message says which. |
| Offline | No contact for 2 minutes. |
| Stopped | The integration said that it stopped. |

- **Sync now**: an online integration starts a sync within a second or so. An offline one gets the request when it reconnects, the card shows **Sync requested** until then.
- **New key**: the old key stops working at once, and a waiting long poll is released. Put the new key in the configuration of the integration and restart it.
- **Delete**: the key stops working at once. The results that the integration brought stay, with their label.

The card refreshes itself every 5 seconds. The **Activity** tab shows the scans of every integration with their progress, and a journal of what each integration reported. The message and the counters come from the integration and are shown as plain text.

## API

Base path `/api/integrations/self`, on the port of the report server. The key goes in `Authorization: Bearer gwint_...` or `X-API-Key: gwint_...`. Bodies are JSON. Every request counts as a contact, for the **online** status.

Errors are `{"error": "..."}` with:

| status | when |
|---|---|
| `400` | Invalid body or argument, the message says what. |
| `401` | Missing or unknown key, or a key that is not an integration key. |
| `404` | Unknown scan (scans are kept in memory, a restart forgets them). |
| `413` | Body too large. |
| `429` | Too many scans waiting, retry after `Retry-After` seconds. |

### `GET /api/integrations/self`

Who the key belongs to, and the limits of the server. Call it at start to check the key.

```json
{
  "id": 1,
  "name": "redamon",
  "created_at": "2026-12-12T21:04:11Z",
  "gowitness_version": "3.2.2",
  "limits": {
    "max_urls_per_scan": 4096,
    "max_filter_urls": 20000,
    "max_wait_seconds": 55,
    "scans_running_at_once": 2,
    "max_label_length": 128
  }
}
```

### `POST /api/integrations/self/status`

What the card shows. Send it at start, when a sync begins and ends, and when something goes wrong.

```json
{
  "version": "gowitness-redamon 0.1.0",
  "state": "idle",
  "message": "Watching 3 project(s), no recon running.",
  "last_sync_at": "2026-12-13T09:12:00Z",
  "stats": { "projects": 3, "recon_running": 0, "sent_last_sync": 12 }
}
```

| field | |
|---|---|
| `state` | Required: `starting`, `idle`, `syncing`, `scanning`, `error` or `stopped`. |
| `version` | Up to 64 characters. |
| `message` | Up to 512 characters, longer ones are cut. |
| `last_sync_at` | RFC 3339 time of the last successful sync, optional. |
| `stats` | Object of up to 20 entries, shown in their order. Names of 1 to 64 characters (`_` is shown as a space), values are strings (128 characters at most), numbers, booleans or `null`. |

Answers `{"ok": true}`.

### `GET /api/integrations/self/wait?timeout=50`

Long poll: waits for a **Sync now** click, up to `timeout` seconds (default 50, at most 55, below the 60 second timeout of common reverse proxies). Answers `{"sync": true}` at once if a sync was requested, even while the integration was offline, and the request is then consumed. Answers `{"sync": false}` at the timeout.

Keep one long poll open at all times: it is what makes **Sync now** immediate, and it keeps the integration online between syncs. These requests are not written to the access log.

### `POST /api/integrations/self/filter`

Which URLs gowitness does not know yet. Send everything your source has, then scan only what comes back in `new`.

```json
{ "urls": ["https://app.acme.test", "http://10.0.0.5:8080"], "rescan_after_hours": 0, "retry_after_hours": 24 }
```

```json
{ "new": ["http://10.0.0.5:8080"], "known": 1, "invalid": [], "total": 2 }
```

- Up to 20000 URLs per call. Duplicates count once: `http://Host`, `http://host/` and `http://host:80` are the same URL.
- A URL is **known** when a stored result has it, or when a scan queued it less than `retry_after_hours` ago and stored nothing: the scan still runs, or the target did not answer. Unreachable targets are therefore not sent again at every sync.
- `rescan_after_hours` (default `0`, never): results older than this do not count, to capture again pages that may have changed.
- `retry_after_hours` (default `24`): when to try again a target that did not answer. `0` retries at once.
- `invalid` lists what is not a full `http://` or `https://` URL.

### `POST /api/integrations/self/scans`

Queues a scan, the same scan engine as `start_scan` of the [MCP server](MCP.md).

```json
{ "urls": ["http://10.0.0.5:8080"], "label": "redamon:acme", "options": { "threads": 4, "timeout": 20 } }
```

- Targets: at least one of `urls`, `cidrs` (with `ports`, default `[80, 443]`), `nmap_xml` (with `nmap_all_ports`), `nessus_xml`, and `hostnames` for the exports. Up to 4096 URLs per scan.
- `label`: label of the stored results, up to 128 characters. Default: the name of the integration. `""` for no label.
- `options`: `window_x`, `window_y`, `user_agent`, `headers`, `proxy`, `timeout`, `delay`, `format`, `full_page`, `threads` (1 to 20), as in [MCP.md](MCP.md).

Answers `202` with the scan:

```json
{
  "scan_id": "3f2a1c9e",
  "status": "queued",
  "source": "integration:redamon",
  "label": "redamon:acme",
  "sources": "1 URL(s)",
  "targets": 1,
  "results_stored": 0,
  "queued_at": "2026-12-13T09:12:01Z",
  "duration_seconds": 0
}
```

Two scans run at once, the next ones wait (`queued`). With 20 scans already waiting, the answer is `429` with `Retry-After`: send the rest at the next sync, the filter still lists those URLs as new. The queue is shared with the MCP server.

### `GET /api/integrations/self/scans`

The recent scans of this integration, newest first: `{"scans": [...]}`, each as above. Count the ones that are not `done` to report a `scanning` state.

### `GET /api/integrations/self/scans/{scan_id}`

One scan, with `started_at`, `finished_at` and the ids of its stored results (`result_ids`, the first 500). `results_stored` can stay below `targets`: unreachable targets are not stored. `progress` counts the URLs handed to the browser so far. A scan cancelled from the **Activity** tab is `done` with `cancelled: true`, and the URLs it never reached are forgotten: `filter` lists them as new again.

## writing an integration

A loop that works well, in pseudo code:

```text
whoami()                                 # check the key, read the limits
report(state="starting")
in the background: forever { if wait(timeout=50).sync: wake up the main loop }

forever:
    report(state="syncing")
    urls  = read_source()                # your API, cheap when nothing changed
    fresh = filter(urls).new             # in chunks of max_filter_urls
    for chunk in fresh by max_urls_per_scan:
        start_scan(chunk, label=...)     # stop at 429, the rest goes next time
    report(state="scanning" if scans() has some not done else "idle", message, stats, last_sync_at)
    sleep until the next sync, or until the background poll wakes you up
```

- Poll your source adaptively: often while it is busy, rarely when it is idle. **Sync now** covers the rest.
- Back off on errors, and report them: the message is what the operator reads first.
- Keep labels stable (`<integration>:<project>`), they are how results are found later.
- Report `stopped` when you shut down cleanly.

## limits

| limit | value |
|---|---|
| URLs per scan | 4096 |
| URLs per filter call | 20000 |
| Scans running at once / waiting | 2 / 20, shared with the MCP server |
| Long poll | 55 s at most |
| Label | 128 characters |
| Status | message 512 characters, 20 stats |
| Online | a request in the last 2 minutes |

## security

- **An integration decides what gowitness visits.** Scans browse from the gowitness server, internal addresses included. Connect only sources you trust, and check that what they find is in scope.
- **Integration keys** only reach this API: they cannot read results, change settings or use the MCP server. Each integration has its own key, replace it from the card if it leaks.
- Messages and counters reported by integrations are shown as text, never as HTML.
