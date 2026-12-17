//go:build !linux && !darwin && !freebsd

package main

import "errors"

func loadBootstrap(string) (bootstrap, error) {
	return nil, errors.New("Go plugin bootstrap is unsupported on this platform; use mcp.RunStdioBootstrap in a customer command")
}
