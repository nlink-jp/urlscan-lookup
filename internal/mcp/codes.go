package mcp

// The codes of urlscan-lookup's tool errors beside mcptool's own
// invalid_arguments, missing_argument and internal_error (ADR-0003).
// usage.md's recovery table lists every one; usage_test.go pins that.
const (
	CodeNoAPIKey     = "no_api_key"    // no urlscan key is configured
	CodeRateLimited  = "rate_limited"  // urlscan's quota is spent for now
	CodeTooLarge     = "too_large"     // an answer was larger than this server reads
	CodeGone         = "gone"          // the scan result was deleted
	CodeNotReady     = "not_ready"     // no screenshot (yet)
	CodeNetworkError = "network_error" // urlscan could not be reached or answered badly
)
