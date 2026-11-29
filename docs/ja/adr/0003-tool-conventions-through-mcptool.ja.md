# ADR-0003: ツールの作法を nlink-jp/mcptool にする

| 項目 | 値 |
|-------|-----|
| Status | **Accepted**（2026-11-29） |
| Date | 2026-11-29 |
| Binds | urlscan-lookup |
| Decision makers | nlink-jp maintainers |
| Triggered by | 組織 ADR-031（MCP のツールの作法を 1 つのモジュールに置き、サーバは写すのをやめる）。issue nlink-jp/urlscan-lookup#2 |

## Context

ADR-0002 で、プロトコル層を nlink-jp/mcp に移した。その上の作法は、このリポに写したままだった。
- `internal/mcp/server.go` の殻（`toolResult`・`contentItem`・`textResult`・ディスパッチ）と `errorResult`・`jsonResult`
- `decodeArgs`・`argNames`
- 起動の差し替え口（`notifyContext`・`mcpStdin`・`mcpStdout`）
- 探り 3 種と管の上のクライアントの試験

urlscan-lookup は、構造化されたエラー（`{code, message}`）を持つ lookup である（mcptool の移行の方針の家系 B。参照実装は shodan-lookup の ADR-0002）。

## Decision

mcptool の移行の方針（`docs/ja/migration.ja.md`、v0.1.5 まで）に従う。このリポに当てはまる項目は次のとおり。

1. **ツールの登録（方針 §2.1）**:
   - `scan_url`・`get_result`・`search`・`get_screenshot` は、それぞれの引数の構造体を `mcptool.Add` で登録する。
   - `get_usage`・`get_quota` は `AddNoArgs` で登録する。いまのスキーマは空の `properties: {}` を持つので、そのまま残す。
   - スキーマと構造体の名前の集合は一致していた（登録が確かめる）。
2. **ハンドラとエラー（方針 §2.2）**: 引数の誤りは、いまの `invalid_input` から mcptool の 2 つのコードにそろえる（利用者の判断、2026-11-28）。

| 失敗 | いまのコード | これからのコード | details |
|---|---|---|---|
| `url`・`uuid`・`query` が無い・`null` | `invalid_input` | `missing_argument`（mcptool） | `argument: <名前>` |
| `url`・`uuid`・`query` が空文字列 | `invalid_input` | `invalid_arguments` | `argument: <名前>` |
| `url` が安全の検査を通らない（http/https でない、ホストが無い、制御文字） | `invalid_input` | `invalid_arguments` | `argument: "url"` |
| `visibility` が private・unlisted・public のどれでもない | `invalid_input` | `invalid_arguments` | `argument: "visibility"` |
| `uuid` が 36 文字の形でない | `invalid_input` | `invalid_arguments` | `argument: "uuid"` |
| 未知の名前・型の誤り | `invalid_input` | `invalid_arguments`（mcptool） | `argument: <名前>` |
| 鍵が無い・利用枠を使い切った・読む上限を超えた・消された・まだ無い・問い合わせの失敗 | `no_api_key`・`rate_limited`・`too_large`・`gone`・`not_ready`・`network_error` | いまのまま | — |
| 結果を書き出せない | `network_error` | `internal_error`（mcptool） | — |

   - 文言は、いまの文をそのまま使う（検査の文も、そのまま）。必須の引数の無い呼び出しは mcptool が断るので、文言が `provide '…'` から mcptool の `missing required argument "…"` になる（空文字列の引数は、いまの文のまま）。
   - `scan_url` の `url`・`visibility` と、`get_screenshot` の `uuid` の検査は、エンジンが呼ばれる前に、エンジンと同じ順・同じ関数（`validate.URL`・`validate.Visibility`・`validate.UUID`）でハンドラが行う。どの引数の誤りかを名指すためである。`get_result` は、エンジンが断りうる引数が 1 つ（`uuid`）しかないので、ハンドラは検査をせず、エンジンの誤りをその名前で返す。`search` の引数はエンジンが断らず、断りうるのはハンドラ自身の空の `query` の検査だけである。同じ関数を呼ぶので、CLI と MCP の受け入れは分かれない。
   - `visibility` を省いた `scan_url` は、設定の既定を使う。既定は設定を読むときに検査する（下の「見つけた不具合」）。
   - `get_screenshot` の画像は、文の block（mcptool が値を書くのと同じ 1 行の JSON）と image の block を `mcptool.Blocks` で返す。
3. **起動（方針 §2.3）**: `cmdMCP` は `mcp.New(e, cfg, version)` でサーバを作り、`serve.Run` で動かす。`mcp.Serve`・`notifyContext`・`mcpStdin`・`mcpStdout` は消す。信号の試験は `serve.NotifyContext` の差し替え口で行い、入出力は `serve.Options` で渡す。mcptool の既定の選択肢（`Workers` 1、`QueueDepth` 256、Warn 以上を stderr に出すログ）は、いままでの値と同じである（ADR-0002 の決定 2）。取り消しは、これまでどおり呼び出しの ctx で urlscan.io への要求を止める（ADR-0002 の決定 5）。
4. **試験（方針 §5）**:
   - ツールの試験は `tooltest` の上に置く。手書きの行で書いた試験は、行を `tooltest` のクライアントの呼び出しに変える土台（`serveOverClient`）の上で残す。
   - `tooltest.ProbeMatrix` を 1 本と `tooltest.SchemaContract` を 1 本置く（パスを返すツールは無い）。
   - 失敗のコードごとに、MCP の上の試験を 1 本以上置く。文言は全体で比べ、検査の文は検査そのものの誤りと比べる。
   - 移行の前後は `mcpsnap` で突き合わせる（前の記録は v0.5.0、鍵を外した環境。送る呼び出しは、どれも引数の読み取りで断られ、urlscan.io への問い合わせは起きない）。
5. **依存**: `github.com/nlink-jp/mcptool` v0.1.5 を足す（下限は v0.1.1。ADR-031 §3）。
6. **版**: minor を上げる（v0.6.0）。

## 外から見える変化（mcptool の詳細設計 §5.1 から）

- 値の JSON が 1 行になる（字下げをやめる）。値は同じ。`get_screenshot` の文の block も 1 行になる。
- `<`・`>`・`&` が逃がされずに届く。`\u003c`・`\u003e`・`\u0026` ではなく、そのまま届く。値は同じ。具体的には次のものである。
  - 結果の値: `submitted_url`・`final_url`・`report_url`・`screenshot_url`・`result_url`、`server`・`asn_name`・`tags`・`brands`・`categories`、`related_domains`、`search` の各行の `url`・`domain`、`raw` の応答。
  - 誤りの文: `network_error`・`rate_limited` の文に入る urlscan.io の誤りの本文、`request failed` の文に入る要求の URL（`search` の問い合わせは `&` を含む）、URL を解けなかったときの検査の文に入る、呼び出し側の URL。urlscan.io が JSON でない本文を 200 で返したときの、読み取りの誤りの文（HTML のページなら `invalid character '<' looking for beginning of value`）。
- 引数の誤りのコードが、上の表のとおりになり、`details.argument` に名前が入る。未知の名前・型の誤りの文言は `unknown argument "…"`・`argument "…" must be …` になる。
- 誤りが重なった呼び出しで、最初に返す誤りが変わりうる（未知 → 必須 → 型の順）。
- 結果を書き出せないとき（`raw` が JSON として壊れているときだけ起きる）は、`network_error` の `encode result: …` ではなく、mcptool の `internal_error` になる。
- 説明書（`usage.md`）の回復の表を、上のコードで書き直す。

これらの変化は 1 つのコミットにまとめる。どれも殻を mcptool に替えたことから生じ、ほかと切り離しては得られない。

## 見つけた不具合（移行で閉じる。別のコミットで直したものは、そう書く）

- 結果を書き出せないときのコードが `network_error` だった（方針 §4 の「結果の書き出しの失敗のコードが誤っている」の 1 本）。
- 安全の検査の誤りが、どの引数かを持たない `invalid_input` で返っていた（上の 2）。
- 説明書の回復の表に `timeout`（「ポーリングが予算内に終わらなかった」）の行があった。MCP のツールはポーリングしない（`get_result` は 1 回取りに行くだけで、ポーリングは CLI の `scan` だけが行う）ので、どのツールもこのコードを返さない。コードと行を消した。
- 他のホストへのリダイレクトが `API-Key` の見出しを運んでいた（net/http は、`Authorization`・`Cookie` 以外の独自の見出しをリダイレクト先へそのまま送る）。他のホストへのリダイレクトでは鍵を落とし、https から http へのリダイレクトは断るようにした（`security(urlscan)` のコミット）。
- 設定の既定の公開範囲（`URLSCAN_LOOKUP_VISIBILITY`・`[scan] default_visibility`）が検査されていなかった。誤った値でも読み込まれ、`visibility` を省いた `scan_url` がすべて、呼び出し側の引数の誤りのように断られた。設定を読むときに、設定の名前を挙げて断るようにした（`fix(config)` のコミット）。ほかの設定の誤った値（`URLSCAN_LOOKUP_TIMEOUT_SECONDS` など）と同じく、すべてのコマンドが起動の時点で止まる。

## Consequences

- `internal/mcp` には、ツール・スキーマ・コードの一覧だけが残る。
- 作法の不具合は mcptool の 1 回の修正で直り、下限を上げれば届く。

## Alternatives considered

| 案 | 採らない理由 |
|---|---|
| いまの殻を残し、中で mcptool を呼ぶ | 写しが残る。ADR-031 §6 の検査（`ToolServer` を mcptool の外で作らない）も通らない |
| 検査の誤りをエンジンに返させ、文言で引数を見分ける | 文言は変わりうる。エンジンと同じ関数を先に呼べば、どの引数かが分かる |
| 既定の公開範囲の誤りを、`scan_url` が既定を使うときにだけ断る | 誤った設定のまま起動し、最初の走査まで気づかれない。ほかの設定の誤った値は、すでに起動の時点で止めている |

## References

- 組織 ADR-031、ADR-030、ADR-021 §4
- nlink-jp/mcptool v0.1.5: `docs/ja/migration.ja.md`、`docs/ja/design.ja.md` §5.1
- ADR-0002、shodan-lookup の ADR-0002
- issue nlink-jp/urlscan-lookup#2
