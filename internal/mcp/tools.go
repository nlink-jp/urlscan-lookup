package mcp

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/nlink-jp/mcptool"

	"github.com/nlink-jp/urlscan-lookup/internal/config"
	"github.com/nlink-jp/urlscan-lookup/internal/engine"
	"github.com/nlink-jp/urlscan-lookup/internal/urlscan"
	"github.com/nlink-jp/urlscan-lookup/internal/validate"
)

// usageMarkdown is the operating manual returned by the get_usage tool.
//
//go:embed usage.md
var usageMarkdown string

// Instructions is the hint a client receives when it opens the server (the
// MCP `instructions` field, in initialize or server/discover) that makes
// get_usage discoverable and steers clients away from common errors.
const Instructions = "urlscan-lookup investigates a suspicious URL via the urlscan.io API. " +
	"Scans are asynchronous: scan_url submits and returns a uuid immediately (default visibility PRIVATE — " +
	"pass visibility \"public\" only to deliberately publish the scan to the world), then poll get_result " +
	"with that uuid (a \"processing\" status is normal, not an error). Use search for OpSec-safe historical " +
	"lookups that never touch the target. Tool errors are structured JSON ({code, message}). " +
	"Call get_usage for the full tool reference, quota notes, and error-recovery table."

// obj builds a tool's input schema. Every schema goes through here so that
// org ADR-021 §10's `additionalProperties: false` is set once instead of being
// remembered per tool — the next tool added gets the closed schema for free.
func obj(props map[string]any, required ...string) map[string]any {
	s := map[string]any{"type": "object", "properties": props, "additionalProperties": false}
	if len(required) > 0 {
		s["required"] = required
	}
	return s
}

// toolsList returns the advertised tool set with JSON Schema for each input.
func toolsList() []map[string]any {
	return []map[string]any{
		{
			"name":        "get_usage",
			"description": "Return this server's operating manual (markdown): the tools, result schema, quota notes, and error-recovery table. Call it once before first use.",
			"inputSchema": obj(map[string]any{}),
		},
		{
			"name":        "scan_url",
			"description": "Submit a NEW active scan of a URL to urlscan.io and return its uuid immediately (the scan runs asynchronously — poll get_result with the uuid). Default visibility is PRIVATE (visible only to this account); pass visibility \"public\" ONLY to deliberately publish the scan to the world (including the attacker). Consumes the low free-plan scan quota.",
			"inputSchema": obj(map[string]any{
				"url":        map[string]any{"type": "string", "description": "The http(s) URL to scan."},
				"visibility": map[string]any{"type": "string", "enum": []string{"private", "unlisted", "public"}, "description": "Scan visibility (default private)."},
				"country":    map[string]any{"type": "string", "description": "Scanning PoP country code, e.g. jp, de (to defeat geo-fenced phishing)."},
				"tags":       map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Tags to attach."},
				"referer":    map[string]any{"type": "string", "description": "Referer header to send."},
				"user_agent": map[string]any{"type": "string", "description": "User-Agent to send."},
			}, "url"),
		},
		{
			"name":        "get_result",
			"description": "Fetch a scan result by uuid. While the scan is still running it returns {status:\"processing\"} — that is normal; poll again after a few seconds. Returns the normalized verdict, final URL, observed IPs/domains, and counts.",
			"inputSchema": obj(map[string]any{
				"uuid":    map[string]any{"type": "string", "description": "The scan uuid returned by scan_url."},
				"refresh": map[string]any{"type": "boolean", "description": "Bypass the local cache and re-fetch."},
			}, "uuid"),
		},
		{
			"name":        "search",
			"description": "Search the historical PUBLIC scan database (passive; never touches the target — OpSec-safe). Query uses urlscan's ElasticSearch syntax, e.g. 'domain:example.com' or 'page.ip:1.2.3.4'.",
			"inputSchema": obj(map[string]any{
				"query":        map[string]any{"type": "string", "description": "urlscan search query (ElasticSearch syntax)."},
				"size":         map[string]any{"type": "integer", "description": "Number of results (default 100)."},
				"search_after": map[string]any{"type": "string", "description": "Pagination cursor (sort value of the last row)."},
				"refresh":      map[string]any{"type": "boolean", "description": "Bypass the local cache and re-fetch."},
			}, "query"),
		},
		{
			"name":        "get_screenshot",
			"description": "Fetch a scan's screenshot PNG. It comes back inline as MCP image content when it fits the server's budget (4 MiB by default) so you can look at it directly. A larger one is not returned as bytes and is not written anywhere: the reply carries its size, the budget that stopped it, and the urlscan.io URL to fetch it from. Nothing is written to disk.",
			"inputSchema": obj(map[string]any{
				"uuid":   map[string]any{"type": "string", "description": "The scan uuid."},
				"inline": map[string]any{"type": "boolean", "description": "Return the image inline when it fits the budget (default true). Set false if your client cannot take image content; the reply then carries the size and the URL only."},
			}, "uuid"),
		},
		{
			"name":        "get_quota",
			"description": "Report the account's remaining urlscan API quota per action (public/private/unlisted scan, search, retrieve) across the day/hour/minute windows. Free-plan quotas are low — check before batch scanning.",
			"inputSchema": obj(map[string]any{}),
		},
	}
}

// register adds every tool of toolsList to ms, in order, each with its
// arguments decoded by mcptool before the handler runs (ADR-0003).
func (s *server) register(ms *mcptool.Server) error {
	handlers := map[string]func(t mcptool.Tool) error{
		"get_usage": func(t mcptool.Tool) error {
			return mcptool.AddNoArgs(ms, t, func(context.Context) (any, error) { return mcptool.Text(usageMarkdown), nil })
		},
		"scan_url":       func(t mcptool.Tool) error { return mcptool.Add(ms, t, s.toolScanURL) },
		"get_result":     func(t mcptool.Tool) error { return mcptool.Add(ms, t, s.toolGetResult) },
		"search":         func(t mcptool.Tool) error { return mcptool.Add(ms, t, s.toolSearch) },
		"get_screenshot": func(t mcptool.Tool) error { return mcptool.Add(ms, t, s.toolGetScreenshot) },
		"get_quota":      func(t mcptool.Tool) error { return mcptool.AddNoArgs(ms, t, s.toolGetQuota) },
	}
	for _, def := range toolsList() {
		name, _ := def["name"].(string)
		desc, _ := def["description"].(string)
		schema, err := json.Marshal(def["inputSchema"])
		if err != nil {
			return fmt.Errorf("tool %s: %w", name, err)
		}
		add, ok := handlers[name]
		if !ok {
			return fmt.Errorf("tool %s has no handler", name)
		}
		if err := add(mcptool.Tool{Name: name, Description: desc, InputSchema: schema}); err != nil {
			return fmt.Errorf("tool %s: %w", name, err)
		}
	}
	return nil
}

// argErr is an argument error the handler finds: invalid_arguments naming
// the argument (ADR-0003).
func argErr(name, msg string) error {
	return mcptool.NewError(mcptool.CodeInvalidArguments, msg).With("argument", name)
}

// scanArgs are scan_url's arguments; their names are its schema's.
type scanArgs struct {
	URL        string   `json:"url"`
	Visibility string   `json:"visibility"`
	Country    string   `json:"country"`
	Tags       []string `json:"tags"`
	Referer    string   `json:"referer"`
	UserAgent  string   `json:"user_agent"`
}

func (s *server) toolScanURL(ctx context.Context, a scanArgs) (any, error) {
	if a.URL == "" {
		return nil, argErr("url", "provide 'url' (an http(s) URL to scan)")
	}
	// The engine's checks, in its order, before it is called: each names
	// the argument at fault. A visibility left out is the configured one,
	// which the configuration has already checked.
	if _, err := validate.URL(a.URL); err != nil {
		return nil, argErr("url", err.Error())
	}
	if a.Visibility != "" {
		if _, err := validate.Visibility(a.Visibility); err != nil {
			return nil, argErr("visibility", err.Error())
		}
	}
	vis := a.Visibility
	if vis == "" {
		vis = s.cfg.Visibility
	}
	sub, err := s.e.Submit(ctx, a.URL, engine.ScanOptions{
		Visibility: vis,
		Country:    a.Country,
		Tags:       a.Tags,
		Referer:    a.Referer,
		UserAgent:  a.UserAgent,
	})
	if err != nil {
		return nil, mapError(err, "url")
	}
	return map[string]any{
		"status":     "submitted",
		"uuid":       sub.UUID,
		"visibility": sub.Visibility,
		"result_url": sub.Result,
		"message":    "scan submitted; poll get_result with this uuid (allow ~10s before the first poll)",
	}, nil
}

// resultArgs are get_result's arguments; their names are its schema's.
type resultArgs struct {
	UUID    string `json:"uuid"`
	Refresh bool   `json:"refresh"`
}

func (s *server) toolGetResult(ctx context.Context, a resultArgs) (any, error) {
	if a.UUID == "" {
		return nil, argErr("uuid", "provide 'uuid'")
	}
	res, err := s.e.Result(ctx, a.UUID, a.Refresh)
	switch {
	case errors.Is(err, urlscan.ErrNotReady):
		return map[string]any{"status": "processing", "uuid": a.UUID,
			"message": "scan is still running; poll again in a few seconds"}, nil
	case errors.Is(err, urlscan.ErrGone):
		return nil, mcptool.NewError(CodeGone, "scan result has been deleted")
	case err != nil:
		return nil, mapError(err, "uuid")
	}
	return res, nil
}

// searchArgs are search's arguments; their names are its schema's.
type searchArgs struct {
	Query       string `json:"query"`
	Size        int    `json:"size"`
	SearchAfter string `json:"search_after"`
	Refresh     bool   `json:"refresh"`
}

func (s *server) toolSearch(ctx context.Context, a searchArgs) (any, error) {
	if a.Query == "" {
		return nil, argErr("query", "provide 'query' (urlscan ElasticSearch syntax)")
	}
	res, err := s.e.Search(ctx, a.Query, a.Size, a.SearchAfter, a.Refresh)
	if err != nil {
		// The engine refuses none of search's arguments, so no name is given.
		return nil, mapError(err, "")
	}
	return res, nil
}

// toolGetScreenshot returns a scan's screenshot PNG as MCP image content when
// it fits the inline budget (config.DefaultScreenshotMaxBytes unless
// configured); a larger one is reported with its size and its urlscan.io URL.
// screenshotArgs are get_screenshot's arguments; their names are its
// schema's.
type screenshotArgs struct {
	UUID   string `json:"uuid"`
	Inline *bool  `json:"inline"`
}

func (s *server) toolGetScreenshot(ctx context.Context, a screenshotArgs) (any, error) {
	if a.UUID == "" {
		return nil, argErr("uuid", "provide 'uuid'")
	}
	clean, err := validate.UUID(a.UUID)
	if err != nil {
		return nil, argErr("uuid", err.Error())
	}
	png, err := s.e.Screenshot(ctx, clean)
	if errors.Is(err, urlscan.ErrNotReady) {
		return nil, mcptool.NewError(CodeNotReady, "screenshot not available (scan still processing or has none)")
	}
	if errors.Is(err, urlscan.ErrTooLarge) {
		// Past the most this server reads, which is past every inline budget:
		// reported, not delivered, like any screenshot above the budget. Its
		// exact size is not known, so bytes is absent.
		return map[string]any{
			"uuid":           clean,
			"inline":         false,
			"screenshot_url": screenshotURL(s.cfg.BaseURL, clean),
			"note": fmt.Sprintf("screenshot is larger than %d MiB, the most this server reads; "+
				"fetch it from screenshot_url", urlscan.MaxResponseBytes>>20),
		}, nil
	}
	if err != nil {
		return nil, mapError(err, "uuid")
	}

	budget := s.cfg.ScreenshotMaxBytes
	if budget <= 0 {
		budget = config.DefaultScreenshotMaxBytes
	}
	inline := (a.Inline == nil || *a.Inline) && len(png) <= budget
	out := map[string]any{
		"uuid":           clean,
		"bytes":          len(png),
		"inline":         inline,
		"screenshot_url": screenshotURL(s.cfg.BaseURL, clean),
	}
	// A screenshot is the one result here a model has to *see*, and MCP carries
	// image content natively. What this server does NOT do is turn the image
	// into a file of its own choosing above a threshold and hand back a path:
	// that shape was retired fleet-wide on 2026-09-06 — a server cannot know the
	// caller's context window, and putting a large response on disk is the
	// runtime's job. So an oversized screenshot is reported, not delivered, and
	// the URL is what anyone (runtime or person) fetches it from.
	if !inline {
		out["note"] = fmt.Sprintf("screenshot is %d bytes, above the %d-byte inline budget; "+
			"fetch it from screenshot_url", len(png), budget)
	}
	if !inline {
		return out, nil
	}
	// The text block, written as mcptool writes a value, then the image.
	text, err := oneLine(out)
	if err != nil {
		return nil, mcptool.NewError(mcptool.CodeInternal, "the result could not be encoded")
	}
	return mcptool.Blocks(
		mcptool.Block{Type: "text", Text: text},
		mcptool.Block{Type: "image", Data: base64.StdEncoding.EncodeToString(png), MimeType: "image/png"},
	), nil
}

// oneLine encodes v as mcptool writes a value: one line, HTML characters
// kept, no trailing newline.
func oneLine(v any) (string, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return "", err
	}
	return strings.TrimSuffix(buf.String(), "\n"), nil
}

// screenshotURL is urlscan.io's own address for a scan's PNG — the same path
// the client fetches. Reported rather than guessed at by the caller, and the
// only thing this server hands back when the image is too large to inline.
func screenshotURL(baseURL, uuid string) string {
	return strings.TrimRight(baseURL, "/") + "/screenshots/" + uuid + ".png"
}

func (s *server) toolGetQuota(ctx context.Context) (any, error) {
	q, err := s.e.Quota(ctx)
	if err != nil {
		return nil, mapError(err, "")
	}
	return q, nil
}

// mapError gives an engine or client error its code. An invalid input left
// for the engine to find is the argument named field (ADR-0003).
func mapError(err error, field string) error {
	switch {
	case errors.Is(err, validate.ErrInvalid):
		if field == "" {
			return mcptool.NewError(mcptool.CodeInvalidArguments, err.Error())
		}
		return argErr(field, err.Error())
	case errors.Is(err, urlscan.ErrNoKey):
		return mcptool.NewError(CodeNoAPIKey, "no urlscan API key configured (set URLSCAN_API_KEY)")
	case errors.Is(err, urlscan.ErrRateLimited):
		return mcptool.NewError(CodeRateLimited, err.Error())
	case errors.Is(err, urlscan.ErrTooLarge):
		return mcptool.NewError(CodeTooLarge, err.Error())
	default:
		return mcptool.NewError(CodeNetworkError, err.Error())
	}
}
