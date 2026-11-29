// Package mcp serves urlscan-lookup's urlscan.io lookups as Model Context
// Protocol tools over stdio. The protocol — both eras, framing, versions,
// cancellation — is nlink-jp/mcp's (organization ADR-030, ADR-0002); the tool
// conventions — argument decoding, structured errors, results, serving — are
// nlink-jp/mcptool's (organization ADR-031, ADR-0003). This package holds the
// tools, their schemas and their error codes.
package mcp

import (
	"github.com/nlink-jp/mcptool"

	"github.com/nlink-jp/urlscan-lookup/internal/config"
	"github.com/nlink-jp/urlscan-lookup/internal/engine"
)

// server holds the shared engine and the configuration; every tool call goes
// through the engine, so MCP and CLI behaviour cannot diverge.
type server struct {
	e   *engine.Engine
	cfg *config.Config
}

// New returns the MCP server for e, its tools registered in their listed
// order. Serve it with mcptool/serve's Run.
func New(e *engine.Engine, cfg *config.Config, version string) (*mcptool.Server, error) {
	s := &server{e: e, cfg: cfg}
	ms, err := mcptool.New(mcptool.Info{Name: "urlscan-lookup", Version: version, Instructions: Instructions}, mcptool.Options{})
	if err != nil {
		return nil, err
	}
	if err := s.register(ms); err != nil {
		return nil, err
	}
	return ms, nil
}
