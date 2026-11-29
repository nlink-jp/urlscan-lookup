package mcp

import (
	"testing"

	"github.com/nlink-jp/mcp/client"
	"github.com/nlink-jp/mcptool"

	"github.com/nlink-jp/urlscan-lookup/internal/urlscan"
	"github.com/nlink-jp/urlscan-lookup/internal/validate"
)

// strictClient answers every call, so a refusal below is the arguments'.
func strictClient() *fakeClient {
	return &fakeClient{
		submit: &urlscan.SubmitResponse{UUID: "u1", Visibility: "private"},
		result: &urlscan.Result{},
		quota:  &urlscan.Quota{},
	}
}

// strictErr runs one call on a fresh server that must fail and returns its
// structured error.
func strictErr(t *testing.T, tool, args string) *mcptool.Error {
	t.Helper()
	e, cfg := testServer(t, strictClient())
	return toolErr(t, openWith(t, e, cfg, client.Options{}), tool, args)
}

// TestUnknownArgumentIsRefusedByName is the enforcing half of org ADR-021 §4:
// additionalProperties:false only tells a client what is allowed, and a client
// that does not check the schema sends the typo anyway. Every tool must refuse
// it, and the error must name the offending argument — a caller that is told
// only "invalid arguments" has to re-read the schema to find its own typo.
//
// `visibility` is the sharpest case in the fleet. Dropped, it falls back to
// the configured default, so a typo turns "scan this privately" into "scan it
// however the config says" and turns a deliberate `public` into a scan that
// was never published — and on this server the difference is whether the
// attacker can see that they are being investigated.
func TestUnknownArgumentIsRefusedByName(t *testing.T) {
	cases := []struct {
		tool  string
		args  string
		field string
	}{
		{"scan_url", `{"url":"https://example.com","visibilty":"public"}`, "visibilty"},
		{"scan_url", `{"url":"https://example.com","useragent":"x"}`, "useragent"},
		{"get_result", `{"uuid":"u1","refesh":true}`, "refesh"},
		{"search", `{"query":"domain:example.com","limit":10}`, "limit"},
		{"get_screenshot", `{"uuid":"0199b3c4-0000-4000-8000-000000000000","workspace_root":"/tmp"}`, "workspace_root"},
		{"get_quota", `{"verbose":true}`, "verbose"},
		{"get_usage", `{"topic":"visibility"}`, "topic"},
		// The schema names are lower case; another case is another name.
		{"scan_url", `{"URL":"https://example.com"}`, "URL"},
		{"scan_url", `{"url":"https://example.com","Visibility":"public"}`, "Visibility"},
	}
	for _, tc := range cases {
		t.Run(tc.tool+"/"+tc.field, func(t *testing.T) {
			te := strictErr(t, tc.tool, tc.args)
			if te.Code != mcptool.CodeInvalidArguments || te.Details["argument"] != tc.field ||
				te.Message != `unknown argument "`+tc.field+`"` {
				t.Errorf("%s: %+v, want invalid_arguments naming %q", tc.tool, te, tc.field)
			}
		})
	}
}

// A wrong-typed argument is refused as malformed, naming it — not reported
// as missing, which is a misleading answer to a request that did provide it.
func TestMalformedArgumentsAreRefused(t *testing.T) {
	cases := []struct{ tool, args, field, msg string }{
		{"scan_url", `{"url":1}`, "url", `argument "url" must be a string`},
		{"scan_url", `{"url":"https://example.com","tags":"phish"}`, "tags", `argument "tags" must be an array`},
		{"get_result", `{"uuid":1}`, "uuid", `argument "uuid" must be a string`},
		{"search", `{"query":"domain:example.com","size":"all"}`, "size", `argument "size" must be an integer`},
		{"get_screenshot", `{"uuid":"0199b3c4-0000-4000-8000-000000000000","inline":"no"}`, "inline", `argument "inline" must be a boolean`},
	}
	for _, tc := range cases {
		t.Run(tc.tool+"/"+tc.field, func(t *testing.T) {
			te := strictErr(t, tc.tool, tc.args)
			if te.Code != mcptool.CodeInvalidArguments || te.Details["argument"] != tc.field || te.Message != tc.msg {
				t.Errorf("%s %s: %+v, want invalid_arguments %q", tc.tool, tc.args, te, tc.msg)
			}
		})
	}
}

// A required argument left out is mcptool's missing_argument naming it; one
// given as an empty string is the handler's invalid_arguments naming it.
func TestARequiredArgumentLeftOutOrEmptyIsNamed(t *testing.T) {
	for tool, field := range map[string]string{"scan_url": "url", "get_result": "uuid", "search": "query", "get_screenshot": "uuid"} {
		te := strictErr(t, tool, `{}`)
		if te.Code != mcptool.CodeMissingArgument || te.Details["argument"] != field || te.Message != `missing required argument "`+field+`"` {
			t.Errorf("%s with no %s: %+v", tool, field, te)
		}
		te = strictErr(t, tool, `{"`+field+`":""}`)
		if te.Code != mcptool.CodeInvalidArguments || te.Details["argument"] != field {
			t.Errorf("%s with an empty %s: %+v", tool, field, te)
		}
	}
}

// A value the safety gate refuses is invalid_arguments naming the argument,
// with the gate's own message whole, before anything reaches urlscan.
func TestTheGatesRefusalNamesTheArgument(t *testing.T) {
	_, badUUID := validate.UUID("u1")
	_, badVis := validate.Visibility("secret")
	_, badURL := validate.URL("javascript:alert(1)")
	for _, c := range []struct {
		tool, args, field string
		want              error
	}{
		{"scan_url", `{"url":"javascript:alert(1)"}`, "url", badURL},
		{"scan_url", `{"url":"https://example.com","visibility":"secret"}`, "visibility", badVis},
		{"get_result", `{"uuid":"u1"}`, "uuid", badUUID},
		{"get_screenshot", `{"uuid":"u1"}`, "uuid", badUUID},
	} {
		if c.want == nil {
			t.Fatalf("the gate let %s through", c.args)
		}
		te := strictErr(t, c.tool, c.args)
		if te.Code != mcptool.CodeInvalidArguments || te.Details["argument"] != c.field || te.Message != c.want.Error() {
			t.Errorf("%s %s: %+v, want invalid_arguments naming %q: %q", c.tool, c.args, te, c.field, c.want)
		}
	}
}

// TestOmittedArgumentsStillMeanNone pins the boundary: strict decoding must
// not turn a legitimately argument-less call into an error.
func TestOmittedArgumentsStillMeanNone(t *testing.T) {
	for _, args := range []string{``, `,"arguments":{}`, `,"arguments":null`} {
		fc := &fakeClient{quota: &urlscan.Quota{}}
		req := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_quota"` + args + `}}`
		m, isErr := toolText(t, drive(t, fc, req)[0])
		if isErr {
			t.Errorf("get_quota with arguments %q was refused: %v", args, m)
		}
	}
}

// The module answers arguments that are not an object with -32602; they
// never reach the tool.
func TestNonObjectArgumentsAreAProtocolError(t *testing.T) {
	resps := drive(t, &fakeClient{}, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"scan_url","arguments":["https://example.com"]}}`)
	if resps[0].Error == nil || resps[0].Error.Code != -32602 {
		t.Errorf("array arguments: %+v, want -32602", resps[0])
	}
}
