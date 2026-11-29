# ADR-0003: Take the tool conventions from nlink-jp/mcptool

| Item | Value |
|-------|-----|
| Status | **Accepted** (2026-11-29) |
| Date | 2026-11-29 |
| Binds | urlscan-lookup |
| Decision makers | nlink-jp maintainers |
| Triggered by | Organization ADR-031 (the MCP tool conventions live in one module, and servers stop copying them). Issue nlink-jp/urlscan-lookup#2 |

## Context

ADR-0002 moved the protocol layer onto nlink-jp/mcp. The conventions above it were still copied into this repository:
- the shell in `internal/mcp/server.go` (`toolResult`, `contentItem`, `textResult`, the dispatch) and `errorResult`, `jsonResult`
- `decodeArgs`, `argNames`
- the serving hooks (`notifyContext`, `mcpStdin`, `mcpStdout`)
- the three probes and the client-over-pipe tests

urlscan-lookup is a lookup with structured errors (`{code, message}`): family B of mcptool's migration policy, whose reference implementation is shodan-lookup (its ADR-0002).

## Decision

Follow mcptool's migration policy (`docs/en/migration.md`, through v0.1.5). The items that apply here:

1. **Registering the tools (policy §2.1)**:
   - `scan_url`, `get_result`, `search` and `get_screenshot` are registered with `mcptool.Add`, each with its own argument struct.
   - `get_usage` and `get_quota` are registered with `AddNoArgs`. Their schemas have an empty `properties: {}`, which stays.
   - The schemas and the structs had the same set of names (registration checks it).
2. **Handlers and errors (policy §2.2)**: argument errors move from today's `invalid_input` to mcptool's two codes (the user's decision, 2026-11-28).

| Failure | Code today | Code from now | details |
|---|---|---|---|
| `url`, `uuid` or `query` left out, or `null` | `invalid_input` | `missing_argument` (mcptool) | `argument: <name>` |
| `url`, `uuid` or `query` an empty string | `invalid_input` | `invalid_arguments` | `argument: <name>` |
| `url` fails the safety gate (not http/https, no host, a control character) | `invalid_input` | `invalid_arguments` | `argument: "url"` |
| `visibility` none of private, unlisted, public | `invalid_input` | `invalid_arguments` | `argument: "visibility"` |
| `uuid` not the 36-character form | `invalid_input` | `invalid_arguments` | `argument: "uuid"` |
| An unknown name, a wrong type | `invalid_input` | `invalid_arguments` (mcptool) | `argument: <name>` |
| No key, quota spent, past the read limit, deleted, not ready, request failed | `no_api_key`, `rate_limited`, `too_large`, `gone`, `not_ready`, `network_error` | unchanged | — |
| The result cannot be encoded | `network_error` | `internal_error` (mcptool) | — |

   - Messages stay as they are, the gate's included. A call without a required argument is refused by mcptool, so its message changes from `provide '…'` to mcptool's `missing required argument "…"` (an empty-string argument keeps today's message).
   - `scan_url` runs the `url` and `visibility` checks, and `get_screenshot` the `uuid` check, before the engine is called, in the engine's order and with the same functions (`validate.URL`, `validate.Visibility`, `validate.UUID`), so the error can name the argument at fault. `get_result` has one argument the engine can refuse, so an engine refusal names it (`uuid`) without a check of the handler's own; the engine refuses none of `search`'s, and only the handler's own check of an empty `query` can. Because they are the same functions, the CLI and MCP cannot come to accept different things.
   - A `scan_url` that omits `visibility` uses the configured default, which is checked when the configuration loads (see "Defects found" below).
   - `get_screenshot` returns its image with `mcptool.Blocks`: a text block (one line of JSON, as mcptool writes a value) and an image block.
3. **Serving (policy §2.3)**: `cmdMCP` builds the server with `mcp.New(e, cfg, version)` and runs it with `serve.Run`. `mcp.Serve`, `notifyContext`, `mcpStdin` and `mcpStdout` go. The signal test uses the `serve.NotifyContext` hook, and the streams are passed in `serve.Options`. mcptool's default options (`Workers` 1, `QueueDepth` 256, a log of Warn and above to stderr) are the values used until now (ADR-0002 decision 2). A cancellation stops the request to urlscan.io through the call's ctx, as before (ADR-0002 decision 5).
4. **Tests (policy §5)**:
   - The tool tests sit on `tooltest`. The tests written as request lines stay, on a shim (`serveOverClient`) that turns each line into a call on a `tooltest` client.
   - One `tooltest.ProbeMatrix` and one `tooltest.SchemaContract` (no tool returns a path).
   - Every failure code has at least one test at the MCP level. Messages are compared whole, and a gate's message against the gate's own error.
   - Before and after are compared with `mcpsnap` (before: v0.5.0, with the keys unset; every call it sends is refused while the arguments are read, so nothing reaches urlscan.io).
5. **Dependency**: add `github.com/nlink-jp/mcptool` v0.1.5 (floor v0.1.1; ADR-031 §3).
6. **Version**: a minor bump (v0.6.0).

## What changes outside (from mcptool's detailed design §5.1)

- A value's JSON is one line (no more indentation). The values are the same. `get_screenshot`'s text block is one line too.
- `<`, `>` and `&` arrive as they are, not as `\u003c`, `\u003e`, `\u0026`. The values are the same. Concretely:
  - result values: `submitted_url`, `final_url`, `report_url`, `screenshot_url`, `result_url`; `server`, `asn_name`, `tags`, `brands`, `categories`; `related_domains`; each `search` row's `url` and `domain`; the `raw` answer.
  - error texts: urlscan.io's error body in a `network_error` or `rate_limited` message; the request URL in a `request failed` message (a `search` query contains `&`); the caller's URL in the gate's message when it could not be parsed; the decoder's message when urlscan.io answers 200 with a body that is not JSON (an HTML page gives `invalid character '<' looking for beginning of value`).
- Argument errors take the codes in the table above, with the name in `details.argument`. An unknown name or a wrong type reads `unknown argument "…"` or `argument "…" must be …`.
- In a call with several errors, the one reported first may change (unknown, then required, then type).
- A result that cannot be encoded (which happens only when `raw` is broken JSON) is mcptool's `internal_error`, not `network_error` with `encode result: …`.
- The recovery table in the manual (`usage.md`) is rewritten with the codes above.

These changes go in one commit. Each comes from replacing the shell with mcptool, and none can be had apart from the others.

## Defects found (closed by the migration; those fixed in a commit of their own say so)

- A result that could not be encoded had the code `network_error` (one of policy §4's "the encode failure has the wrong code").
- A gate error came back as `invalid_input`, which does not say which argument (item 2 above).
- The manual's recovery table had a row for `timeout` ("a polled scan did not finish within the budget"). The MCP tools never poll (`get_result` fetches once; only the CLI's `scan` polls), so no tool answers with that code. The code and the row are gone.
- A redirect to another host carried the `API-Key` header (net/http forwards custom headers other than `Authorization` and `Cookie` to the redirect's host). A redirect to another host now drops the key, and one from https to http is refused (the `security(urlscan)` commit).
- The configured default visibility (`URLSCAN_LOOKUP_VISIBILITY`, `[scan] default_visibility`) was never checked. A bad value loaded, and then every `scan_url` that omitted `visibility` was refused as if the caller had passed a bad argument. It is now refused when the configuration loads, naming the setting (the `fix(config)` commit). As with a bad value of any other setting (`URLSCAN_LOOKUP_TIMEOUT_SECONDS` and the rest), every command stops at start.

## Consequences

- `internal/mcp` keeps only the tools, the schemas and the list of codes.
- A defect in the conventions is fixed once in mcptool and arrives here when the floor is raised.

## Alternatives considered

| Option | Why not |
|---|---|
| Keep the shell and call mcptool inside it | The copy stays, and ADR-031 §6's check (no `ToolServer` built outside mcptool) fails |
| Let the engine return the gate's error and tell the argument from the wording | Wording can change. Calling the engine's own functions first says which argument it is |
| Refuse a bad default visibility only when `scan_url` uses the default | The server starts on a bad setting and nobody notices until the first scan. A bad value of any other setting already stops it at start |

## References

- Organization ADR-031, ADR-030, ADR-021 §4
- nlink-jp/mcptool v0.1.5: `docs/en/migration.md`, `docs/en/design.md` §5.1
- ADR-0002, shodan-lookup's ADR-0002
- Issue nlink-jp/urlscan-lookup#2
