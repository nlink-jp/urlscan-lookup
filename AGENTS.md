# AGENTS.md — urlscan-lookup

## What this is

A CLI + local MCP server that investigates a suspicious URL via the
**urlscan.io API v1**. It has two modes: an **active scan** (submit the URL to
urlscan's sandbox browser and capture its behaviour) and a **passive search**
(query the historical public-scan database without touching the target). It
caches result/search responses locally with a TTL so repeated lookups do not
re-spend the low free-plan quota. The URL-layer sibling of `whois-lookup`,
`asn-lookup`, `abuse-lookup`, `tor-exit-lookup`, `icloud-relay-lookup`, and
`doh-lookup`.

## Build & test

```bash
make build      # → dist/urlscan-lookup  (NEVER `go build` directly)
make test       # go test -race -cover ./...
make check      # lint + test + build-all
make build-all  # cross-compile linux/{amd64,arm64}, darwin/arm64, windows/amd64
make vuln            # govulncheck over the build; `make package` runs it first and stops on a finding
make verify-release  # gate: notarized, fresh, runs at this version, clean linux archives (run before upload)
```

Go 1.27.4+. **No third-party dependencies** — the standard library, plus nlink-jp
modules written on the same rule (`github.com/nlink-jp/mcp` for the MCP
protocol, organization ADR-030, ADR-0002; `github.com/nlink-jp/mcptool` for the
tool conventions, organization ADR-031, ADR-0003). A urlscan.io
free-plan API key is required at runtime (`URLSCAN_API_KEY`).

## Layout

```
main.go                 Entry point; sets main.version, calls app.Run.
internal/validate/      Pre-network safety gate: URL + UUID + visibility.
internal/urlscan/       urlscan API v1 client + response normalizers.
  client.go             Submit/Result/Search/Quota/Screenshot; API-Key header;
                        backoff+jitter on 429/5xx; ErrNotReady/ErrGone/ErrRateLimited.
  types.go              Normalized Result/SearchResult/Quota + lenient wire decode.
internal/cache/         TTL JSON cache; atomic write; key = namespace+hash(id).
internal/config/        Sectioned-TOML subset + env/flag resolution.
internal/engine/        Ties validate+client+cache. Submit and Poll are separate
                        (async job style); Result/Search/Quota are cache-aware.
internal/app/           CLI: dispatch, scan/search/result/screenshot/quota/cache/mcp, output.
internal/mcp/           MCP tools on nlink-jp/mcptool (protocol: nlink-jp/mcp, both eras; ADR-0002, ADR-0003)
  codes.go              The tool error codes (the manual's recovery table lists each).
  usage.md              Embedded get_usage manual.
```

## Key design decisions

- **Two modes, one engine.** Active `scan` (submit → poll) and passive
  `search`/`result` share the engine, so CLI and MCP cannot diverge.
- **Safe visibility default.** Active scans default to `private`; `public`
  (world-visible, indexed) requires an explicit flag. This asymmetry is the
  central OpSec decision — never change the default.
- **Async MCP.** urlscan's submit (UUID immediately) / result (404 until ready)
  is inherently async. `scan_url` returns the UUID immediately and never
  blocks; `get_result` polls and returns `{status:"processing"}` while running.
  The UUID is the job handle (no separate job id, unlike image-forge).
- **HTTP client is an interface** (`urlscan.Doer`, `engine.Client`) so the
  engine is tested without touching the network.
- **In-house backoff, no nlk.** Exponential + jitter with the standard library,
  honoring `Retry-After` / `X-Rate-Limit-Reset`. No LLM ⇒ no nlk dependency.
- **Dynamic quota.** Free-plan per-action quotas are low and vary; read them
  live from `/user/quotas/` and `X-Rate-Limit-*`, never hardcoded.
- **result/search cached; scan not.** A new scan always generates a new
  result, so it is never served from cache.
- **A screenshot comes back in the response; this server writes nothing.**
  `get_screenshot` appends an MCP `image` content block when the PNG is at or
  below `cfg.ScreenshotMaxBytes` (default 4 MiB, the ceiling chrome-pilot-mcp
  also uses — base64 inflates by a third and an inline image is replayed with
  the conversation every round). Above it the screenshot is **reported, not
  delivered**: `bytes`, `inline: false`, a `note` naming the budget, and
  `screenshot_url`. No truncation — half a PNG is nothing — and no file: a
  server writing data into a file it chose and returning the path was retired
  fleet-wide on 2026-09-06, because it cannot know the caller's context window.
  See `docs/en/adr/0001-screenshots-in-the-response.md`. Do not reintroduce a
  workspace here; if a future tool's *product* is a file, that is ADR-021's
  `work_dir`, which is a different thing.
  An image content block must not carry an empty `text` key: a client that only
  reads text would see an empty answer. mcptool's `Block` omits empty fields;
  `TestTheImageBlockHasNoTextKey` pins it.
- **No LLM judgment.** Verdicts are urlscan's; analysis is left to the caller.

## Gotchas

- **The MCP protocol is nlink-jp/mcp's, the tool conventions nlink-jp/mcptool's**
  (ADR-0002, ADR-0003; organization ADR-030, ADR-031). `internal/mcp` never
  handles `initialize` or decodes arguments itself: `New` registers
  `toolsList()` with `mcptool.Add` / `AddNoArgs` (the argument structs' names
  must be the schema's — registration checks it), and `cmdMCP` runs it with
  `serve.Run`. Handlers return values, or `*mcptool.Error` with a code from
  `codes.go`; a new failure gets a code and a row in usage.md's recovery table
  (`TestUsageHasARowForEveryCode`). `scan_url` checks `url` and `visibility`,
  and `get_screenshot` `uuid`, with the engine's own `validate` functions
  before calling it, so the error names the argument; keep that order the
  engine's. `get_result` names `uuid` from the engine's error; `search`'s
  only refusal is the handler's own empty-`query` check. Tests run on
  `mcptool/tooltest` (`clienttest_test.go`: `openWith`, `toolErr`,
  `serveOverClient` for the tests written as request lines, the probe matrix,
  the schema contract); compare codes and messages whole —
  `invalid_arguments` contains `invalid_argument`. Before initialize,
  `tools/*` is -32602 — the module's rule, not a defect.

- The auth header name is **`API-Key`** exactly — urlscan rejects `x-api-key`.
- **A redirect must not carry the key.** net/http forwards every header but
  `Authorization` and `Cookie` to a redirect's host, `API-Key` included. The
  client's `CheckRedirect` (`keyStaysHome`) drops the key for another host and
  refuses https → http; `TestARedirectToAnotherHostDropsTheKey` pins it. Keep
  it when touching the client.
- `result`/`screenshot` return **HTTP 404 while a scan is still running**
  (→ `ErrNotReady`, surfaced as "processing"), **410 when deleted** (→ `ErrGone`).
- Only **HTTP 200** responses consume quota; a 429 does not.
- Poll timing follows urlscan guidance: **wait 10s, then poll every 2s.**
- The free-plan **private-scan quota is 50/day** (50/hour, 5/minute; measured
  2026-07-17) — low, so check `quota` before batch scanning. Other free limits:
  public 5000/day, unlisted 1000/day, search 1000/day, retrieve 10000/day,
  livescan 0 (unavailable).
- The `/user/quotas/` `limits` object mixes per-action quotas with plan
  metadata (`features`, `queryableFields`, `maxSearchResults`, a nested `files`
  object); the client extracts only objects carrying a `day` window.
- `search` on a free key sees only public scans (`queryVisibility: ["public"]`).
- **Tool schemas are closed and mcptool enforces it.** Every `inputSchema`
  is built by `obj()` in `internal/mcp/tools.go`, which sets
  `additionalProperties: false` (org ADR-021 §10); `mcptool.Add` refuses to
  register an open schema or one whose names are not the argument struct's.
  mcptool decodes every call before the handler runs: an undeclared name
  (in any other case too) or a wrong type is `invalid_arguments` naming it,
  a required one left out is `missing_argument`, and nothing runs — so a
  misspelt `visibility` cannot fall back to the configured default. Omitted
  or `null` arguments still mean the empty object. Do not read raw arguments
  in a handler. `get_screenshot` is no exception: its `workspace_root` was
  withdrawn along with the file it named (ADR-0001).
- **The default visibility is checked when the configuration loads.** A bad
  `URLSCAN_LOOKUP_VISIBILITY` / `[scan] default_visibility` stops every command
  at start, as a bad value of any other setting does — not each `scan_url`
  that omits `visibility`, which would blame the caller's arguments.
- **No MCP tool polls.** `get_result` fetches once; only the CLI's `scan`
  calls `engine.Poll`, so `ErrPollTimeout` never reaches a tool and has no
  code.

## Status

Scaffolding complete and **validated against the real free-plan API**
(2026-07-17): `quota` / `search` / `scan` (private) / `result` / `screenshot`
and the MCP `get_quota` + `get_result` async path all work. Tests pass
(validate, config, cache, urlscan client, engine, mcp). Released and in the
Homebrew tap; the work-directory contract does not apply here, because this
server writes nothing (ADR-0001).
