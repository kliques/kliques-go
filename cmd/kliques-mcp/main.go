package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"

	"github.com/kliques/kliques-go/mcp"
)

type bootstrap func(context.Context) (mcp.Operations, error)

func main() {
	if len(os.Args) > 1 && (os.Args[1] == "-h" || os.Args[1] == "--help") {
		fmt.Fprintln(os.Stdout, "Usage: kliques-mcp [fixture]")
		fmt.Fprintln(os.Stdout, "Set KLIQUES_MCP_BOOTSTRAP_MODULE to a Go plugin exporting CreateKliquesClient().")
		fmt.Fprintln(os.Stdout, "Use 'fixture' for deterministic credential-free MCP conformance testing.")
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "fixture" {
		if len(os.Args) != 2 {
			fmt.Fprintln(os.Stderr, "Error: fixture does not accept arguments")
			os.Exit(1)
		}
		if err := mcp.RunStdio(fixtureOperations{}, os.Stdin, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "Error:", err)
			os.Exit(1)
		}
		return
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	factory, err := loadBootstrap(os.Getenv("KLIQUES_MCP_BOOTSTRAP_MODULE"))
	if err == nil {
		var operations mcp.Operations
		operations, err = factory(ctx)
		if err == nil {
			err = mcp.RunStdioContext(ctx, operations, os.Stdin, os.Stdout)
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
		os.Exit(1)
	}
}
