---
title: Minimal Go console app
description: A runnable Go example using the published Kliques Go SDK module
---

## Overview

This runnable example uses the public Go SDK to create a protected Caller identity, select an eligible text Bridge, encrypt and submit a chat job, poll for a result, and decrypt it. It also supports status, result recovery, and cancellation by job ID. It deliberately does not submit any job during `init`, `capabilities`, `status`, `result`, or `cancel`.

## 1. Set up Go and a project

Use Go **1.26.12 or compatible** (`go.mod` currently declares `go 1.26.12`). The module is [github.com/kliques/kliques-go@v0.0.1](https://pkg.go.dev/github.com/kliques/kliques-go@v0.0.1). Install it with `go get github.com/kliques/kliques-go@v0.0.1`, or choose another release you have verified. The module is a repository-root Go module; this checkout can run the example directly without a separate `go.mod`.

From this repository:

```sh
cd sdk/go
go run ./examples/minimal help
go run ./examples/minimal init
```

For a separate app, copy `main.go` (not `main_test.go`) into a new directory, then from that directory:

```sh
# From sdk/go in this checkout; the app directory is outside the checkout.
mkdir -p "$HOME/kliques-minimal"
cp examples/minimal/main.go "$HOME/kliques-minimal/main.go"
cd "$HOME/kliques-minimal"
go mod init example.com/kliques-minimal
go get github.com/kliques/kliques-go@v0.0.1
go mod tidy
go run . help
```

The copied `main.go` uses these imports; `kcrypto` avoids colliding with Go's standard `crypto` package name:

```go
import (
    "github.com/kliques/kliques-go/client"
    kcrypto "github.com/kliques/kliques-go/crypto"
    "github.com/kliques/kliques-go/store"
)
```

If your environment cannot access the Go proxy, use a checkout with the module already available to validate locally. There are no local replacement directives in the copied program; do not use a checkout-only `replace` in a distributable project. The example itself does not require a separate go.mod inside `examples/minimal`.

## 2. Configure credentials and a protected store

```sh
export KLIQUES_API_ORIGIN='https://api.kliques.com'
export KLIQUES_ACCOUNT_ID='your-account-id'
export KLIQUES_API_KEY='your-account-api-key'
export KLIQUES_STORE_PATH="$HOME/.kliques/minimal.json"
# Generate once, save securely, and restore the SAME value on subsequent runs:
export KLIQUES_STORE_PASSPHRASE="$(openssl rand -base64 32)"
```

Set `KLIQUES_API_ORIGIN` to `https://api.kliques.com`, the reference implementation's default; override it only for a different environment. Use an HTTPS origin (no `/external/v1` suffix); the SDK appends `/external/v1/`. `KLIQUES_API_KEY` is an account API key from the developer portal, not a Caller enrollment secret. The example reads it from the environment and does not store it. `KLIQUES_ACCOUNT_ID` is required for submission and result decryption; `init` saves it when supplied. `status`, `cancel`, and `capabilities` require only the origin/API key, not a local identity or store. `init` requires only the protected-store passphrase and may run offline; it prints public Caller metadata only. The local `store.NewEncryptedFile` path defaults to `.kliques/minimal.json` and its passphrase must contain at least **32 bytes**. It encrypts state, writes atomically, and uses POSIX `0700`/`0600` permissions; use a dedicated path and keep the passphrase out of source control and shell history. Re-running `init` reuses the same identity; keep the store and passphrase for result recovery, conversation continuation, and restarts. Do not delete the store between submit and result. The SDK's protected store is for local state, not a general credential vault. A wrong passphrase cannot open an existing store; do not replace the store to recover an accepted job.

## 3. Discover a capability and submit

```sh
# From sdk/go:
go run ./examples/minimal init
go run ./examples/minimal capabilities
# Use an eligible bridge ID from the output if more than one is active:
export KLIQUES_BRIDGE_ID='selected-bridge-id'
go run ./examples/minimal submit 'Say hello in one short sentence.'
```

Capability output columns are `operation`, `bridge_id`, `model`. Only signed schema-4 text-input/text-output capabilities are eligible; the code selects operation `chat` with `kcrypto.SelectCapability`. If several Bridges are eligible, set `KLIQUES_BRIDGE_ID`; an empty ID is allowed when exactly one eligible Bridge is active. The resolver verifies the selected capability and binds it to preparation and encryption. The request uses `Operation: "chat"`, `TargetBridgeID`, and `Capabilities: []string{"textInput", "textOutput"}`. The outer capabilities response has `schema_version: "1.0"`; admitted job protocol/ciphertext is `client.SchemaVersion` (`4.0`). There is no schema downgrade. Generation policy is configured at the Bridge; this example does not send per-job instructions or token overrides.

Core flow from `main.go` (error handling omitted for brevity):

```go
protected, err := store.NewEncryptedFile(storePath, passphrase)
identity, err := loadIdentity(ctx, protected) // use the saved private identity
caller, err := kcrypto.NewCaller(identity, protected, kcrypto.ResolverClient{
    Client: discovery, Account: accountID, BridgeID: bridgeID, Operation: "chat",
})
api, err := client.New(client.Options{BaseURL: origin, APIKey: apiKey, Crypto: caller})
job, err := api.SubmitPlaintext(ctx, client.PlaintextSubmission{
    Content: prompt,
    Requirements: client.JobRequirements{Operation: "chat", TargetBridgeID: bridgeID,
        Capabilities: []string{"textInput", "textOutput"}},
    MaxTransportRetries: 2, MaxRetryDuration: 30 * time.Second,
})
plaintext, err := api.WaitForDecryptedResult(ctx, job.JobID, client.WaitOptions{
    Timeout: 2 * time.Minute, MaximumPollDelay: 10 * time.Second,
})
```

`SubmitPlaintext` encrypts before HTTP submission; it serializes once and reuses the same submission ID, idempotency key and encrypted bytes for transport retries. The app writes `submission_id=...`, then `job_id=...` and `conversation_handle=...` to stderr once accepted; stdout is reserved for command output and plaintext. The submission ID is also the default conversation handle if the service omits one. `KLIQUES_TIMEOUT_SECONDS` optionally changes the 120-second observation window (positive integer); it does not change the 30-second submission retry deadline. If you need to continue a conversation, set `KLIQUES_CONVERSATION_HANDLE` to that value for the next submit; the same protected store and identity must remain available. Do not reuse a submission ID for a new logical prompt; omit `KLIQUES_SUBMISSION_ID` for new work.

## 4. Recover status/result and cancel

```sh
JOB_ID='accepted-job-uuid'
go run ./examples/minimal status "$JOB_ID"
go run ./examples/minimal result "$JOB_ID"
# Optional: request cancellation of an existing job, not a new submission:
go run ./examples/minimal cancel "$JOB_ID"
```

`status` returns job JSON, including `state`, `result_available` and polling guidance; it never submits. `result` fetches the encrypted envelope and decrypts it with the same Caller identity and protected response keys; it never submits and is the restart-safe operation when the accepted job ID is known. The one-shot equivalent is `api.GetDecryptedResult(ctx, id)`; it fails if the service does not yet have a result. `cancel` requests cancellation of an existing job. These commands require a UUID job ID, not a submission ID. If a submission deadline elapses before an accepted job ID is available, the service may already have admitted it: check with the original submission ID, do not blindly submit a new logical attempt. The example prints that ID before HTTP submission; for SDK reconciliation retry the **identical** prompt/requirements/conversation with `KLIQUES_SUBMISSION_ID=<original-id>` (same store/identity), so the SDK reuses the same intent and encrypted bytes. The SDK has no standalone lookup by submission ID. A successful recovery prints the job ID and conversation handle again. If an observation deadline elapses after acceptance, use `status`/`result` with the job ID; no resubmission is necessary.

Errors are written to stderr and exit nonzero. For `*client.APIError`, the example prints `status`, stable `code`, `retry` and detail; use `errors.As(err, &apiErr)`. Retry guidance includes `none`, `same_request`, `new_logical_attempt`, `check_status` and `operator_resolution`; `submission_timeout` and `observation_timeout` use `check_status`. HTTP 4xx/5xx responses are not automatically replayed and redirects are not followed. Cryptographic errors and missing identity/store are non-API errors; they are printed without ciphertext. Do not log private keys, the passphrase, prompts or decrypted results in shared logs. The MCP host, if used separately, must be trusted because it receives decrypted output.

## 5. Offline validation

```sh
cd sdk/go
go test ./examples/minimal
go vet ./examples/minimal
go run ./examples/minimal help
```

Tests use a temporary store and in-process HTTP only; there are no live jobs or credentials required. `go test ./...` additionally runs the SDK suites, and `./validate-local.sh` performs the broader offline validation. The example's `init` is local and safe; `capabilities`, `submit`, `status`, `result`, and `cancel` do contact the configured origin when explicitly run.
