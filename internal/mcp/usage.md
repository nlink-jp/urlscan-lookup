# urlscan-lookup MCP server — operating manual

urlscan-lookup investigates a suspicious URL via the **urlscan.io API v1**. It
submits the URL to urlscan's sandbox browser to capture its real behaviour —
final URL, loaded resources, observed IPs/domains, threat verdicts, and a
screenshot (active scan) — and searches the historical public-scan database
(passive search). A free-plan API key is required (sent in the `API-Key`
header; never logged). Results are cached locally, so repeated `get_result` /
`search` calls do not re-spend the low free-plan quota.

## Safety: visibility

Active scans default to **private** — the scan is visible only to your account.
`unlisted` hides it from public search but exposes it to vetted researchers.
`public` publishes the scan (and the target URL, which may reveal the
attacker's assets or victim-identifying parameters) to the whole world,
including the attacker. **Pass `visibility: "public"` only when you deliberately
intend that.**

## Asynchronous model

Scans are not instant. `scan_url` submits and returns a `uuid` immediately —
it never blocks. Poll `get_result` with that uuid: while the scan runs it
returns `{status: "processing"}`, which is a **normal** state, not an error.
Allow ~10 seconds before the first poll, then poll every couple of seconds.

## Tools

### scan_url

Submit a new active scan. Arguments: `url` (required, http/https),
`visibility` (`private` default | `unlisted` | `public`), `country` (scanning
PoP, e.g. `jp`), `tags` (array), `referer`, `user_agent`. Returns
`{status: "submitted", uuid, visibility, result_url}`. Consumes the scan
quota for the chosen visibility.

### get_result

Fetch a scan result by `uuid` (optional `refresh` to bypass the cache).
Returns `{status: "processing"}` while running, else the normalized result:
`uuid`, `time`, `visibility`, `submitted_url`, `final_url`, `ip`, `asn`,
`asn_name`, `country`, `server`, `malicious`, `score`, `tags`, `brands`,
`categories`, `unique_ips`, `unique_domains`, `requests`,
`malicious_requests`, `related_ips`, `related_domains`, `screenshot_url`,
`report_url`, `raw`.

### search

Search the historical **public** scan database — passive, never touches the
target. Arguments: `query` (required; urlscan ElasticSearch syntax, e.g.
`domain:example.com`, `page.ip:1.2.3.4`, `hash:<sha256>`), `size` (default
100), `search_after` (pagination cursor), `refresh`. Returns `{total,
has_more, results:[{uuid, time, url, domain, ip, asn, country, report_url,
screenshot_url}]}`.

### get_screenshot

Fetch a scan's screenshot PNG. It comes back **as MCP image content** when it
fits the server's inline budget (4 MiB by default), so you can look at it
directly. **Nothing is written to disk.**

Above the budget the screenshot is reported, not delivered: the reply carries
`bytes`, `inline: false`, a `note` naming the budget that stopped it, and
`screenshot_url` — urlscan.io's own address for the PNG — which you or your
runtime can fetch. It is not truncated, because half a PNG is not a smaller
picture. A screenshot larger than 64 MiB, the most this server reads, comes
back the same way without `bytes`: its exact size is not known. Base64 inflates by a third and an inline image is replayed with the
conversation every round, which is what the budget is for.

Arguments: `uuid` (required), `inline` (optional, default true — set false if
your client cannot take image content; the reply then carries the size and the
URL only).

### get_quota

Report remaining quota per action (public/private/unlisted scan, search,
retrieve) across day/hour/minute windows. Free-plan quotas are low; check
before batch scanning.

### get_usage

Returns this manual. No arguments.

## Arguments are strict

Every tool refuses an argument it does not declare, naming it:
`invalid_arguments` with the message `unknown argument "visibilty"` and
`details.argument` set to `visibilty`. Names match exactly, case included —
`URL` is not `url`. A wrong-typed argument is refused the same way
(`argument "size" must be an integer`), and a required argument left out is
`missing_argument` naming it. Nothing runs before the arguments decode, so a
rejected call submits no scan and spends no quota — fix the name or the type
and call again.

This is the enforcing half of the closed schemas (org ADR-021 §4), and
`visibility` is why it matters most here: a misspelt one used to fall back to
the configured default, so asking for `public` and mistyping it published
nothing, and asking for `private` and mistyping it published whatever the
config said.

This holds for every tool, `get_screenshot` included. It used to be the one
exception, while its `workspace_root` argument looked like a rename waiting to
happen; the argument was withdrawn along with the file it named, so there is
nothing left there to be lenient about.

## Errors

Tool errors are structured JSON: `{"code": ..., "message": ..., "details": ...}`;
an argument error names the argument in `details.argument`.

| code | meaning | recovery |
|------|---------|----------|
| `invalid_arguments` | An argument this tool does not declare (names match exactly, case included — usually a typo), one of the wrong JSON type (`tags` is an array, `size` an integer, `refresh`/`inline` booleans), or a value that failed the safety gate (`url` must be http/https with a host; `uuid` the 36-character form; `visibility` private, unlisted or public); `details.argument` names it. Nothing was sent to the network and no quota was spent. | Fix that argument and call again: the message names the specific problem. Every tool answers this way, `get_screenshot` included. |
| `missing_argument` | A required argument (`url`, `uuid`, `query`) was left out; `details.argument` names it. | Give it. |
| `internal_error` | A failure of the server's own (a result that could not be encoded). | Report it; calling again will not help. |
| `no_api_key` | No urlscan API key is configured. | Set `URLSCAN_API_KEY` (a free-plan key) and restart the server. |
| `rate_limited` | A per-action free-plan quota is exhausted (HTTP 429). | Wait for the window to reset; call get_quota to see remaining. Only 200s consume quota. |
| `not_ready` | The screenshot is not generated yet. | The scan may still be running or produced none; poll get_result first. |
| `gone` | The scan result was deleted (HTTP 410). | Nothing to fetch; submit a fresh scan if needed. |
| `network_error` | urlscan was unreachable or answered abnormally. | Retry later; avoid rapid retries — the cache exists for a reason. |
| `too_large` | A urlscan.io answer was larger than 64 MiB, the most this server reads. | Not transient: narrow the request (a search with a smaller `size`). A screenshot this large is not an error — it comes back as `screenshot_url`. |
