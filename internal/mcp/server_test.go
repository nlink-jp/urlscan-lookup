package mcp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/nlink-jp/mcp/client"
	"github.com/nlink-jp/mcptool"

	"github.com/nlink-jp/urlscan-lookup/internal/cache"
	"github.com/nlink-jp/urlscan-lookup/internal/config"
	"github.com/nlink-jp/urlscan-lookup/internal/engine"
	"github.com/nlink-jp/urlscan-lookup/internal/urlscan"
	"github.com/nlink-jp/urlscan-lookup/internal/validate"
)

// fakeClient is a scripted engine.Client for driving the server.
type fakeClient struct {
	png       []byte // Screenshot payload; nil uses a tiny stub
	submit    *urlscan.SubmitResponse
	resultErr error
	result    *urlscan.Result
	quota     *urlscan.Quota

	// What reached urlscan, recorded so a test can pin it.
	submitted []urlscan.SubmitRequest
	searched  []searchCall
	fetched   int
}

// searchCall is one Search as it reached urlscan.
type searchCall struct {
	query       string
	size        int
	searchAfter string
}

func (f *fakeClient) Submit(_ context.Context, req urlscan.SubmitRequest) (*urlscan.SubmitResponse, *urlscan.RateLimit, error) {
	f.submitted = append(f.submitted, req)
	return f.submit, nil, nil
}
func (f *fakeClient) Result(context.Context, string) (*urlscan.Result, *urlscan.RateLimit, error) {
	f.fetched++
	return f.result, nil, f.resultErr
}
func (f *fakeClient) Search(_ context.Context, q string, size int, after string) (*urlscan.SearchResult, *urlscan.RateLimit, error) {
	f.searched = append(f.searched, searchCall{q, size, after})
	return &urlscan.SearchResult{Total: 0}, nil, nil
}
func (f *fakeClient) Quota(context.Context) (*urlscan.Quota, *urlscan.RateLimit, error) {
	return f.quota, nil, nil
}
func (f *fakeClient) Screenshot(context.Context, string) ([]byte, error) {
	if f.png != nil {
		return f.png, nil
	}
	return []byte("png"), nil
}

func testServer(t *testing.T, fc *fakeClient) (*engine.Engine, *config.Config) {
	t.Helper()
	cfg := &config.Config{Visibility: "private", CacheDir: t.TempDir(), CacheTTL: time.Hour, SearchSize: 100}
	e := &engine.Engine{
		Cfg:    cfg,
		Client: fc,
		Cache:  &cache.Store{Dir: cfg.CacheDir},
		Now:    func() time.Time { return time.Unix(1_700_000_000, 0) },
	}
	return e, cfg
}

// drive feeds newline-delimited JSON-RPC requests and returns the decoded
// responses.
func drive(t *testing.T, fc *fakeClient, requests ...string) []response {
	t.Helper()
	return driveWith(t, fc, nil, requests...)
}

// driveWith is drive with a chance to adjust the configuration the server runs
// on, for the settings a caller cannot pass as an argument.
func driveWith(t *testing.T, fc *fakeClient, tune func(*config.Config), requests ...string) []response {
	t.Helper()
	e, cfg := testServer(t, fc)
	if tune != nil {
		tune(cfg)
	}
	out := serveOverClient(t, openWith(t, e, cfg, client.Options{}), strings.Join(requests, "\n")+"\n")
	var resps []response
	dec := json.NewDecoder(strings.NewReader(out.String()))
	for dec.More() {
		var r response
		if err := dec.Decode(&r); err != nil {
			t.Fatalf("decode response: %v", err)
		}
		resps = append(resps, r)
	}
	return resps
}

func toolText(t *testing.T, r response) (map[string]any, bool) {
	t.Helper()
	b, _ := json.Marshal(r.Result)
	var tr toolResult
	if err := json.Unmarshal(b, &tr); err != nil || len(tr.Content) == 0 {
		t.Fatalf("not a tool result: %s", b)
	}
	var m map[string]any
	_ = json.Unmarshal([]byte(tr.Content[0].Text), &m)
	return m, tr.IsError
}

func TestInitializeAndToolsList(t *testing.T) {
	resps := drive(t, &fakeClient{},
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
	)
	if len(resps) != 2 {
		t.Fatalf("want 2 responses, got %d", len(resps))
	}
	b, _ := json.Marshal(resps[1].Result)
	for _, want := range []string{"scan_url", "get_result", "search", "get_screenshot", "get_quota", "get_usage"} {
		if !strings.Contains(string(b), `"`+want+`"`) {
			t.Fatalf("tools/list missing %q: %s", want, b)
		}
	}
}

func TestScanURLReturnsUUID(t *testing.T) {
	fc := &fakeClient{submit: &urlscan.SubmitResponse{UUID: "u1", Visibility: "private", Result: "https://urlscan.io/result/u1/"}}
	resps := drive(t, fc,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"scan_url","arguments":{"url":"https://evil.test/login"}}}`,
	)
	m, isErr := toolText(t, resps[0])
	if isErr {
		t.Fatalf("scan_url errored: %v", m)
	}
	if m["uuid"] != "u1" || m["status"] != "submitted" {
		t.Fatalf("scan_url result: %v", m)
	}
}

// A URL that fails the safety gate is invalid_arguments naming url, with the
// gate's own message, and nothing is submitted.
func TestScanURLRejectsBadURL(t *testing.T) {
	_, gateErr := validate.URL("ftp://x")
	if gateErr == nil {
		t.Fatal("the gate let ftp://x through")
	}
	e, cfg := testServer(t, &fakeClient{})
	te := toolErr(t, openWith(t, e, cfg, client.Options{}), "scan_url", `{"url":"ftp://x"}`)
	if te.Code != mcptool.CodeInvalidArguments || te.Details["argument"] != "url" || te.Message != gateErr.Error() {
		t.Fatalf("got %+v, want invalid_arguments naming url with %q", te, gateErr)
	}
}

func TestGetResultProcessing(t *testing.T) {
	fc := &fakeClient{resultErr: urlscan.ErrNotReady}
	resps := drive(t, fc,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_result","arguments":{"uuid":"01234567-89ab-cdef-0123-456789abcdef"}}}`,
	)
	m, isErr := toolText(t, resps[0])
	if isErr {
		t.Fatalf("processing should be a normal response, not an error: %v", m)
	}
	if m["status"] != "processing" {
		t.Fatalf("want status processing, got %v", m)
	}
}

func TestGetUsageNonEmpty(t *testing.T) {
	resps := drive(t, &fakeClient{},
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_usage"}}`,
	)
	b, _ := json.Marshal(resps[0].Result)
	if !strings.Contains(string(b), "operating manual") {
		t.Fatalf("get_usage should return the manual: %s", b)
	}
}

// toolContent returns the raw content blocks of a tool result.
func toolContent(t *testing.T, r response) []contentItem {
	t.Helper()
	b, _ := json.Marshal(r.Result)
	var tr toolResult
	if err := json.Unmarshal(b, &tr); err != nil {
		t.Fatalf("not a tool result: %s", b)
	}
	return tr.Content
}

func screenshotCall(t *testing.T, fc *fakeClient, extra string) []contentItem {
	t.Helper()
	req := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_screenshot","arguments":{"uuid":"c1b2a3d4-1111-2222-3333-444455556666"%s}}}`, extra)
	return toolContent(t, drive(t, fc, req)[0])
}

// A screenshot is the one result a model has to *see*. MCP carries image
// content natively, so one that fits the budget rides inline.
func TestGetScreenshotReturnsImageInline(t *testing.T) {
	content := screenshotCall(t, &fakeClient{}, "")
	if len(content) != 2 {
		t.Fatalf("want a text block and an image block, got %d: %+v", len(content), content)
	}
	if content[0].Type != "text" || !strings.Contains(content[0].Text, `"inline":true`) {
		t.Errorf("first block must stay the text metadata: %+v", content[0])
	}
	if strings.Contains(content[0].Text, "screenshot_file") {
		t.Errorf("no file is written any more, so no path may be reported: %s", content[0].Text)
	}
	img := content[1]
	if img.Type != "image" || img.MimeType != "image/png" {
		t.Fatalf("second block is not PNG image content: %+v", img)
	}
	raw, err := base64.StdEncoding.DecodeString(img.Data)
	if err != nil || string(raw) != "png" {
		t.Errorf("image data does not decode to the PNG bytes: %v %q", err, raw)
	}
	if img.Text != "" {
		t.Error("an image block must not carry an empty text key — it reads as an empty answer")
	}
}

// Base64 inflates by a third and an inline image is replayed with the
// conversation every round, so a screenshot above the budget is not returned as
// bytes. It is also not written anywhere: a server does not choose a file for
// data (the organization decision of 2026-09-06, this project's ADR-0001). What
// comes back is the size, the budget that stopped it, and the URL.
func TestGetScreenshotOversizedIsReportedNotDelivered(t *testing.T) {
	big := make([]byte, config.DefaultScreenshotMaxBytes+1)
	content := screenshotCall(t, &fakeClient{png: big}, "")
	if len(content) != 1 || content[0].Type != "text" {
		t.Fatalf("an oversized screenshot must not be inlined: %+v", content)
	}
	text := content[0].Text
	for _, want := range []string{
		`"inline":false`,
		"screenshot_url",
		"/screenshots/c1b2a3d4-1111-2222-3333-444455556666.png",
		"above the",
		"inline budget",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the reply does not carry %q: %s", want, text)
		}
	}
	if strings.Contains(text, "screenshot_file") {
		t.Errorf("a path means a file was written, which this server no longer does: %s", text)
	}
}

// The budget is the operator's, and a screenshot that fits a raised one is
// inlined rather than merely described.
func TestGetScreenshotBudgetIsConfigurable(t *testing.T) {
	png := make([]byte, config.DefaultScreenshotMaxBytes+1)
	content := toolContent(t, driveWith(t, &fakeClient{png: png},
		func(c *config.Config) { c.ScreenshotMaxBytes = len(png) },
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_screenshot","arguments":{"uuid":"c1b2a3d4-1111-2222-3333-444455556666"}}}`)[0])
	if len(content) != 2 || content[1].Type != "image" {
		t.Fatalf("a screenshot inside the configured budget must be inlined: %+v", content)
	}
}

// A client that cannot take image content can say so.
func TestGetScreenshotInlineCanBeDeclined(t *testing.T) {
	content := screenshotCall(t, &fakeClient{}, `,"inline":false`)
	if len(content) != 1 || content[0].Type != "text" {
		t.Fatalf("inline:false must return text only: %+v", content)
	}
}

// TestEveryToolSchemaIsValidAndClosed keeps a mistyped argument from reading as
// a real one: org ADR-021 §10 requires every registered schema to set
// additionalProperties:false, and requires this assertion to exist, because a
// rule stated only in prose is re-decided by whoever adds the next tool.
//
// The flag is the declared half of the contract — what a schema-checking client
// refuses before the call. The enforcing half is mcptool, which decodes every
// call against the schema and refuses an unknown argument that arrives anyway
// (ADR-0003); TestUnknownArgumentIsRefusedByName covers it.
func TestEveryToolSchemaIsValidAndClosed(t *testing.T) {
	b, err := json.Marshal(map[string]any{"tools": toolsList()})
	if err != nil {
		t.Fatalf("marshal tool list: %v", err)
	}
	var list struct {
		Tools []struct {
			Name        string `json:"name"`
			InputSchema struct {
				Type                 string `json:"type"`
				AdditionalProperties *bool  `json:"additionalProperties"`
			} `json:"inputSchema"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(b, &list); err != nil {
		t.Fatalf("tool list is not valid JSON: %v", err)
	}
	// Without this the loop below passes by having nothing to check.
	if len(list.Tools) == 0 {
		t.Fatal("toolsList returned no tools")
	}
	for _, tool := range list.Tools {
		if tool.InputSchema.Type != "object" {
			t.Errorf("%s: schema type = %q, want object", tool.Name, tool.InputSchema.Type)
		}
		if tool.InputSchema.AdditionalProperties == nil || *tool.InputSchema.AdditionalProperties {
			t.Errorf("%s: schema should set additionalProperties:false so typos are caught", tool.Name)
		}
	}
}

// The client that opens the server receives the instructions — the hint that
// points it at get_usage — whichever era it opens in.
func TestOpeningCarriesTheInstructions(t *testing.T) {
	e, cfg := testServer(t, &fakeClient{})
	cl := openWith(t, e, cfg, client.Options{})
	if got := cl.Instructions(); got != Instructions {
		t.Errorf("instructions = %q, want the package's Instructions", got)
	}
}

// tooLargeEngine's screenshot is past the most the client reads.
type tooLargeClient struct{ fakeClient }

func (tooLargeClient) Screenshot(context.Context, string) ([]byte, error) {
	return nil, urlscan.ErrTooLarge
}

// A screenshot past the read limit is reported with its URL, as any
// screenshot above the inline budget is, not as a network error.
func TestAScreenshotPastTheReadLimitIsReported(t *testing.T) {
	e, cfg := testServer(t, nil)
	e.Client = &tooLargeClient{}
	cl := openWith(t, e, cfg, client.Options{})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res, err := cl.CallTool(ctx, "get_screenshot", map[string]any{"uuid": "01234567-89ab-cdef-0123-456789abcdef"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var block struct{ Text string }
	_ = json.Unmarshal(res.Content[0], &block)
	if res.IsError || !strings.Contains(block.Text, `"screenshot_url"`) || !strings.Contains(block.Text, `"inline":false`) || strings.Contains(block.Text, `"bytes"`) {
		t.Fatalf("isError=%v %s", res.IsError, block.Text)
	}
}

// An image block carries no text key at all: a client that reads text would
// take an empty one for an empty answer. Read raw, since decoding into a
// struct cannot tell an absent key from an empty one.
func TestTheImageBlockHasNoTextKey(t *testing.T) {
	e, cfg := testServer(t, &fakeClient{})
	res, err := openWith(t, e, cfg, client.Options{}).CallTool(context.Background(), "get_screenshot",
		map[string]any{"uuid": "c1b2a3d4-1111-2222-3333-444455556666"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Content) != 2 {
		t.Fatalf("want a text and an image block: %d", len(res.Content))
	}
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(res.Content[1], &keys); err != nil {
		t.Fatal(err)
	}
	if _, ok := keys["text"]; ok {
		t.Errorf("the image block carries a text key: %s", res.Content[1])
	}
	if string(keys["type"]) != `"image"` || string(keys["mimeType"]) != `"image/png"` {
		t.Errorf("image block: %s", res.Content[1])
	}
}
