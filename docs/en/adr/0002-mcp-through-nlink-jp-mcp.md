# ADR-0002: The MCP protocol layer becomes nlink-jp/mcp — both eras

| Field | Value |
|-------|-------|
| Status | **Accepted** (2026-11-28) |
| Date | 2026-11-28 |
| Binds | urlscan-lookup |
| Decision makers | nlink-jp maintainers |
| Triggered by | Organization ADR-030 (every MCP implementation speaks both eras and takes its protocol layer only from nlink-jp/mcp); issue nlink-jp/urlscan-lookup#1 |

## Context

`internal/mcp/server.go` was a hand-written stdio MCP server speaking the legacy era only (the `initialize`
handshake), so a modern-only client of the 2026-07-28 revision could not reach it. urlscan-lookup is a member of family A
(lookup, first line; nlink-jp/mcp's server-migration §1), whose reference implementation is asn-lookup (its
ADR-0001, which also records the re-measured peers of 2026-11-27: Claude Code 2.1.311, gem-agent and lagent are all
dual-era).

## Decision

> Decisions 1 (`mcp.Serve` keeps its shape), 2 (`Workers`, `QueueDepth`, the logger), 3 (`decodeArgs`'s strict decoding and the isError text) and 6 (a ctx cancelled by the signals passed to `Serve`) are superseded by ADR-0003: the server runs through `mcp.New` and mcptool's `serve.Run` (which takes the signals too), mcptool decodes the arguments, and an argument error moves from `invalid_input` to mcptool's `invalid_arguments` or `missing_argument`, naming the argument in `details.argument`. The options are mcptool's defaults, with the same values.

Follow the common policy (nlink-jp/mcp's `docs/en/server-migration.md`, v0.3.0) as asn-lookup does:

1. **The shape seen from outside stays (policy §2).** `mcp.Serve` keeps its arguments and gains a leading `ctx`, which the policy's signal rule needs (§2). Inside it is a
   `server.ToolServer`: the tools are registered in `toolsList()` order and each handler calls
   `toolsCall(ctx, name, args)`. The hand-written read/write loop, handshake and `rpcError` go.
2. **Options (policy §2)**: `Workers` 1, `QueueDepth` 256, a `slog` to stderr (Warn and above). Name, version and
   instructions as today.
3. **Tool failures (policy §3)**: strict decoding through `decodeArgs` and the isError texts stay; argument names are
   now matched exactly.
4. **Behaviour that changes (policy §4)**: as listed in the CHANGELOG — `tools/*` and unknown methods before initialize
   are -32602; `arguments` that is not an object is -32602; `"id":null` and a request without `"jsonrpc"` are -32600;
   framing changes from `json.Decoder` to one message per line (16 MiB); parse errors and batches no longer end the
   server; a panic is answered -32603; up to 256 calls wait, more get -32603 "server busy".
5. **Cancellation (policy §5)**: `notifications/cancelled` now cancels the call's ctx. A cancelled call stops its urlscan.io request (it ran on a fixed `context.Background()`); a scan whose submission already reached urlscan.io stays submitted. The cache is written whole to a temporary file and renamed, so no entry is ever partial; a temp file left by a process ended part-way (a SIGTERM past the shutdown grace) is removed by `cache clear`.
6. **Signals (policy §2)**: the `mcp` subcommand passes `Serve` a ctx cancelled by SIGINT and SIGTERM.
7. **Dependency and version**: `github.com/nlink-jp/mcp` is added; minor (v0.5.0).

## Defects found (each fixed in its own fix commit)

- An argument spelt in another case (`{"URL": ...}`) was accepted as the declared one; it is now refused by name.
- SIGINT or SIGTERM ended the MCP server by killing the process; a signal now ends it through its context, so its cleanup runs.
- A cancelled call kept its urlscan.io request running: the tools ran on a fixed `context.Background()`. They now run on the call's context.
- `cache clear` left behind the temp file a write leaves when the process ends part-way (a SIGTERM past the shutdown grace, a crash); it now removes it too.
- A 200 whose body broke off returned what had arrived as a success — a truncated screenshot came back inline as an intact PNG — and a body past 32 MiB was cut silently. A body cut short is now an error. The read limit is 64 MiB, the ceiling of `screenshot_max_bytes`, so every budget is reachable; a screenshot past it is reported with its `screenshot_url`, and any other answer past it is the new `too_large` error.

## Consequences

- Modern-only clients reach it too; legacy clients are answered as before.
- Protocol-layer updates arrive through the module.
- Tests replay their requests through the module's `client`; tests of protocol details went (the module tests them);
  a test against the three probe clients was added.

## Alternatives considered

| Alternative | Why not |
|---|---|
| Add `server/discover` to the hand-written layer | Leaves the copy of the handshake that ADR-030 §6 forbids |
| Keep `QueueDepth` at the default 16 | The 17th call sent side by side would be refused as "server busy"; before the move it waited |

## References

- Organization ADR-030, ADR-025, ADR-021 §4
- nlink-jp/mcp v0.3.0: `docs/en/server-migration.md`
- asn-lookup ADR-0001 (family A's reference)
- Issue nlink-jp/urlscan-lookup#1
