package mcp

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/nlink-jp/mcp/client"
	"github.com/nlink-jp/mcptool"

	"github.com/nlink-jp/urlscan-lookup/internal/urlscan"
)

// callText runs one tool that must succeed and returns its first text block.
func callText(t *testing.T, cl *client.Client, tool string, args any) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res, err := cl.CallTool(ctx, tool, args, nil)
	if err != nil {
		t.Fatalf("%s: %v", tool, err)
	}
	var b struct{ Text string }
	_ = json.Unmarshal(res.Content[0], &b)
	if res.IsError {
		t.Fatalf("%s failed: %s", tool, b.Text)
	}
	return b.Text
}

// The visibility a scan is submitted with is the one asked for, or the
// configured default when none is — the property this server exists to get
// right: public publishes the target URL to the world.
func TestTheVisibilityThatReachesUrlscan(t *testing.T) {
	for _, c := range []struct {
		configured, asked, want string
	}{
		{"private", "", "private"},
		{"unlisted", "", "unlisted"},
		{"private", "public", "public"},
		{"public", "private", "private"},
		{"private", " PUBLIC ", "public"},
	} {
		fc := &fakeClient{submit: &urlscan.SubmitResponse{UUID: "u1"}}
		e, cfg := testServer(t, fc)
		cfg.Visibility = c.configured
		args := map[string]any{"url": "https://evil.test/login"}
		if c.asked != "" {
			args["visibility"] = c.asked
		}
		callText(t, openWith(t, e, cfg, client.Options{}), "scan_url", args)
		if len(fc.submitted) != 1 || fc.submitted[0].Visibility != c.want {
			t.Errorf("configured %q, asked %q: submitted %+v, want visibility %q", c.configured, c.asked, fc.submitted, c.want)
		}
	}
}

// Every argument reaches urlscan as given.
func TestEveryArgumentReachesUrlscan(t *testing.T) {
	fc := &fakeClient{submit: &urlscan.SubmitResponse{UUID: "u1"}, result: &urlscan.Result{UUID: someUUID}}
	e, cfg := testServer(t, fc)
	cl := openWith(t, e, cfg, client.Options{})
	callText(t, cl, "scan_url", map[string]any{"url": "https://evil.test/login", "country": "jp",
		"tags": []string{"phish", "case-7"}, "referer": "https://mail.test/", "user_agent": "UA/1"})
	want := urlscan.SubmitRequest{URL: "https://evil.test/login", Visibility: "private", Tags: []string{"phish", "case-7"},
		Country: "jp", Referer: "https://mail.test/", UserAgent: "UA/1"}
	if len(fc.submitted) != 1 || !sameRequest(fc.submitted[0], want) {
		t.Errorf("submitted %+v, want %+v", fc.submitted, want)
	}
	callText(t, cl, "search", map[string]any{"query": "domain:evil.test", "size": 7, "search_after": "123,abc"})
	if len(fc.searched) != 1 || fc.searched[0] != (searchCall{"domain:evil.test", 7, "123,abc"}) {
		t.Errorf("searched %+v", fc.searched)
	}
	// refresh bypasses the cache: a second plain fetch is a hit, a refresh is not.
	callText(t, cl, "search", map[string]any{"query": "domain:evil.test", "size": 7, "search_after": "123,abc"})
	callText(t, cl, "search", map[string]any{"query": "domain:evil.test", "size": 7, "search_after": "123,abc", "refresh": true})
	if len(fc.searched) != 2 {
		t.Errorf("search: %d requests after a cached call and a refresh, want 2", len(fc.searched))
	}
	for range 2 {
		callText(t, cl, "get_result", map[string]any{"uuid": someUUID})
	}
	callText(t, cl, "get_result", map[string]any{"uuid": someUUID, "refresh": true})
	if fc.fetched != 2 {
		t.Errorf("get_result: %d fetches after a cached call and a refresh, want 2", fc.fetched)
	}
}

func sameRequest(a, b urlscan.SubmitRequest) bool {
	return a.URL == b.URL && a.Visibility == b.Visibility && strings.Join(a.Tags, ",") == strings.Join(b.Tags, ",") &&
		a.Country == b.Country && a.Referer == b.Referer && a.UserAgent == b.UserAgent
}

// The results are pinned whole: what a caller polls on is part of the
// contract.
func TestResultsArePinnedWhole(t *testing.T) {
	fc := &fakeClient{submit: &urlscan.SubmitResponse{UUID: "u1", Visibility: "private", Result: "https://urlscan.io/result/u1/"},
		resultErr: urlscan.ErrNotReady}
	e, cfg := testServer(t, fc)
	cl := openWith(t, e, cfg, client.Options{})
	got := callText(t, cl, "scan_url", map[string]any{"url": "https://evil.test/login"})
	want := `{"message":"scan submitted; poll get_result with this uuid (allow ~10s before the first poll)","result_url":"https://urlscan.io/result/u1/","status":"submitted","uuid":"u1","visibility":"private"}`
	if got != want {
		t.Errorf("scan_url = %s\nwant      %s", got, want)
	}
	got = callText(t, cl, "get_result", map[string]any{"uuid": someUUID})
	want = `{"message":"scan is still running; poll again in a few seconds","status":"processing","uuid":"` + someUUID + `"}`
	if got != want {
		t.Errorf("get_result = %s\nwant       %s", got, want)
	}
	if got := callText(t, cl, "get_usage", nil); got != usageMarkdown {
		t.Error("get_usage is not the manual as plain text")
	}
}

// The text block beside a screenshot is written as mcptool writes a value:
// one line, no trailing newline, & kept as it is.
func TestTheScreenshotTextBlockIsWrittenAsAValue(t *testing.T) {
	e, cfg := testServer(t, &fakeClient{})
	cfg.BaseURL = "https://urlscan.test/a&b"
	got := callText(t, openWith(t, e, cfg, client.Options{}), "get_screenshot", map[string]any{"uuid": someUUID})
	want := `{"bytes":3,"inline":true,"screenshot_url":"https://urlscan.test/a&b/screenshots/` + someUUID + `.png","uuid":"` + someUUID + `"}`
	if got != want {
		t.Errorf("text block = %q\nwant         %q", got, want)
	}
}

// A required argument given as an empty string is the handler's own refusal,
// with its message whole.
func TestAnEmptyRequiredArgumentIsNamedWhole(t *testing.T) {
	e, cfg := testServer(t, &fakeClient{})
	cl := openWith(t, e, cfg, client.Options{})
	for _, c := range []struct{ tool, args, field, msg string }{
		{"scan_url", `{"url":""}`, "url", "provide 'url' (an http(s) URL to scan)"},
		{"get_result", `{"uuid":""}`, "uuid", "provide 'uuid'"},
		{"get_screenshot", `{"uuid":""}`, "uuid", "provide 'uuid'"},
		{"search", `{"query":""}`, "query", "provide 'query' (urlscan ElasticSearch syntax)"},
	} {
		te := toolErr(t, cl, c.tool, c.args)
		if te.Code != mcptool.CodeInvalidArguments || te.Details["argument"] != c.field || te.Message != c.msg {
			t.Errorf("%s %s: %+v, want %q", c.tool, c.args, te, c.msg)
		}
	}
}

// The tools are listed in toolsList's order, which is the order a client
// shows them in.
func TestTheToolOrderIsPinned(t *testing.T) {
	e, cfg := testServer(t, &fakeClient{})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	list, err := openWith(t, e, cfg, client.Options{}).ListTools(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tl := range list.Tools {
		names = append(names, tl.Name)
	}
	if want := "get_usage,scan_url,get_result,search,get_screenshot,get_quota"; strings.Join(names, ",") != want {
		t.Errorf("tools = %v, want %s", names, want)
	}
}

// The visibility a scan_url result reports is the one urlscan says it
// applied, not the one asked for: if they differ, the caller must see it.
func TestTheReportedVisibilityIsUrlscans(t *testing.T) {
	fc := &fakeClient{submit: &urlscan.SubmitResponse{UUID: "u1", Visibility: "unlisted"}}
	e, cfg := testServer(t, fc)
	got := callText(t, openWith(t, e, cfg, client.Options{}), "scan_url", map[string]any{"url": "https://evil.test/", "visibility": "private"})
	if !strings.Contains(got, `"visibility":"unlisted"`) {
		t.Errorf("scan_url = %s, want urlscan's visibility", got)
	}
}
