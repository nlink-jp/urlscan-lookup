package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/nlink-jp/mcp/client"
	"github.com/nlink-jp/mcptool"

	"github.com/nlink-jp/urlscan-lookup/internal/urlscan"
)

// failingClient answers every request with err.
type failingClient struct{ err error }

func (f failingClient) Submit(context.Context, urlscan.SubmitRequest) (*urlscan.SubmitResponse, *urlscan.RateLimit, error) {
	return nil, nil, f.err
}
func (f failingClient) Result(context.Context, string) (*urlscan.Result, *urlscan.RateLimit, error) {
	return nil, nil, f.err
}
func (f failingClient) Search(context.Context, string, int, string) (*urlscan.SearchResult, *urlscan.RateLimit, error) {
	return nil, nil, f.err
}
func (f failingClient) Quota(context.Context) (*urlscan.Quota, *urlscan.RateLimit, error) {
	return nil, nil, f.err
}
func (f failingClient) Screenshot(context.Context, string) ([]byte, error) { return nil, f.err }

const someUUID = "01234567-89ab-cdef-0123-456789abcdef"

// Every failure of urlscan's keeps its code over MCP, on every tool that can
// meet it, with the message the manual's recovery table is read against.
func TestEveryFailureKeepsItsCode(t *testing.T) {
	rate := fmt.Errorf("%w (retry after 30s)", urlscan.ErrRateLimited)
	large := fmt.Errorf("%w: past 64 MiB", urlscan.ErrTooLarge)
	down := errors.New("urlscan: HTTP 502")
	calls := []struct{ tool, args string }{
		{"scan_url", `{"url":"https://example.com"}`},
		{"get_result", `{"uuid":"` + someUUID + `"}`},
		{"search", `{"query":"domain:example.com"}`},
		{"get_quota", ``},
	}
	for _, c := range []struct {
		err  error
		code string
		msg  string
	}{
		{urlscan.ErrNoKey, CodeNoAPIKey, "no urlscan API key configured (set URLSCAN_API_KEY)"},
		{rate, CodeRateLimited, rate.Error()},
		{large, CodeTooLarge, large.Error()},
		{down, CodeNetworkError, down.Error()},
	} {
		for _, call := range calls {
			e, cfg := testServer(t, nil)
			e.Client = failingClient{c.err}
			te := toolErr(t, openWith(t, e, cfg, client.Options{}), call.tool, call.args)
			if te.Code != c.code || te.Message != c.msg {
				t.Errorf("%s on %v: %+v, want %s %q", call.tool, c.err, te, c.code, c.msg)
			}
		}
	}
}

// A deleted result is gone; a screenshot not made yet is not_ready.
func TestGoneAndNotReady(t *testing.T) {
	e, cfg := testServer(t, nil)
	e.Client = failingClient{urlscan.ErrGone}
	te := toolErr(t, openWith(t, e, cfg, client.Options{}), "get_result", `{"uuid":"`+someUUID+`"}`)
	if te.Code != CodeGone || te.Message != "scan result has been deleted" {
		t.Errorf("a deleted result: %+v", te)
	}
	e, cfg = testServer(t, nil)
	e.Client = failingClient{urlscan.ErrNotReady}
	te = toolErr(t, openWith(t, e, cfg, client.Options{}), "get_screenshot", `{"uuid":"`+someUUID+`"}`)
	if te.Code != CodeNotReady || te.Message != "screenshot not available (scan still processing or has none)" {
		t.Errorf("a screenshot not made yet: %+v", te)
	}
	// Other failures of get_screenshot keep their codes too.
	e, cfg = testServer(t, nil)
	e.Client = failingClient{urlscan.ErrNoKey}
	if te := toolErr(t, openWith(t, e, cfg, client.Options{}), "get_screenshot", `{"uuid":"`+someUUID+`"}`); te.Code != CodeNoAPIKey {
		t.Errorf("get_screenshot without a key: %+v", te)
	}
}

// A result that cannot be encoded is mcptool's internal_error, not a
// network error: the failure is this server's.
func TestAResultThatCannotBeEncodedIsInternal(t *testing.T) {
	e, cfg := testServer(t, &fakeClient{result: &urlscan.Result{UUID: someUUID, Raw: json.RawMessage(`{not json`)}})
	te := toolErr(t, openWith(t, e, cfg, client.Options{}), "get_result", `{"uuid":"`+someUUID+`","refresh":true}`)
	if te.Code != mcptool.CodeInternal {
		t.Errorf("an unencodable result: %+v, want internal_error", te)
	}
}

// A result is written as mcptool writes a value: one line, and <, > and &
// kept as they are rather than escaped.
func TestResultsAreOneLineWithHTMLKept(t *testing.T) {
	fc := &fakeClient{result: &urlscan.Result{UUID: someUUID, FinalURL: "https://example.com/?a=<b>&c"}}
	e, cfg := testServer(t, fc)
	res, err := openWith(t, e, cfg, client.Options{}).CallTool(context.Background(), "get_result", map[string]any{"uuid": someUUID}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var block struct{ Text string }
	_ = json.Unmarshal(res.Content[0], &block)
	if strings.Contains(block.Text, "\n") || !strings.Contains(block.Text, `"https://example.com/?a=<b>&c"`) {
		t.Errorf("result text: %s", block.Text)
	}
}
