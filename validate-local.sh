#!/bin/sh
set -eu
cd "$(dirname "$0")"
GO=${GO:-$(command -v go || true)}
if [ -z "$GO" ] && [ -x .tools/go/bin/go ]; then GO=.tools/go/bin/go; fi
if [ -z "$GO" ]; then echo 'Go 1.26.12+ is required.' >&2; exit 1; fi
GOFMT=$(command -v gofmt || true)
if [ -z "$GOFMT" ] && [ -x "$("$GO" env GOROOT)/bin/gofmt" ]; then GOFMT="$("$GO" env GOROOT)/bin/gofmt"; fi
if [ -z "$GOFMT" ]; then echo 'gofmt is required.' >&2; exit 1; fi
unformatted=$("$GOFMT" -l $(find client crypto store internal cmd mcp -name '*.go' -type f))
if [ -n "$unformatted" ]; then
  echo 'The following Go files are not formatted:' >&2
  printf '%s\n' "$unformatted" >&2
  exit 1
fi
"$GO" mod tidy -diff
"$GO" vet ./...
"$GO" run ./tests/interop generate .build/go-generated-schema4-vector.json
"$GO" run ./tests/interop validate .build/go-generated-schema4-vector.json
"$GO" test -race ./...
"$GO" mod verify
