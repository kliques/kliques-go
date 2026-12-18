---
title: Kliques Go SDK
description: Development and usage guidance for the Kliques Go schema-4 preview SDK
---

## Overview

First-party Go SDK for the Kliques schema-4 external API. It provides a context-aware REST client, typed protocol errors, immutable schema-4 admission, Ed25519 signing, RFC 9180 HPKE Auth (X25519/HKDF-SHA256/AES-256-GCM), AES-GCM conversation protection, continuation/replay state, and an encrypted protected store.

This is developer-preview quality. Schema downgrade is intentionally unavailable.

## Packages

- `github.com/kliques/kliques-go/client`: REST, protocol models, retries, polling, cancellation, and optional legacy enrollment proof.
- `crypto`: identities, capability resolver, schema-4 signing/envelopes, protected state.
- `store`: encrypted atomic file store with cross-process file locking, CAS, passphrase rotation and POSIX `0700`/`0600` permissions.
- `mcp`: public MCP adapter with exactly five Kliques tools over size-bounded newline-delimited JSON-RPC 2.0.
- `cmd/kliques-mcp`: customer-local stdio MCP command using a protected bootstrap plugin.
- `internal/reference` and `cmd/kliques-reference`: a private reference caller, not an end-user product.

## Requirements

Go 1.26.12 or compatible. Image-chat is implemented for the `v0.0.2` candidate; that tag is not published. The published `v0.0.1` module does not include image input. Install the published module from [pkg.go.dev](https://pkg.go.dev/github.com/kliques/kliques-go@v0.0.1) with `go get github.com/kliques/kliques-go@v0.0.1`. Dependencies and checksums are pinned in `go.mod`/`go.sum`. Cryptography uses the Go standard library plus Cloudflare CIRCL's reviewed RFC 9180 HPKE implementation and `x/crypto/pbkdf2`; the SDK does not implement cryptographic primitives. Cross-process protected-store locking uses the maintained, cross-platform `gofrs/flock` package.

## Client

```go
api, err := client.New(client.Options{
    BaseURL: "https://your-kliques-origin",
    APIKey:  apiKey,
})
if err != nil { return err }

job, err := api.Submit(ctx, client.SubmitOptions{
    Ciphertext: ciphertext,
    EnvelopeVersion: client.SchemaVersion,
    Requirements: client.JobRequirements{Operation: "chat"},
    MaxTransportRetries: 2,
    MaxRetryDuration: 30 * time.Second,
})
result, err := api.WaitForDecryptedResult(ctx, job.JobID, client.WaitOptions{
    Timeout: 2 * time.Minute,
})
```

Submission retries serialize once and reuse the same `submission_id`, idempotency key and bytes under one deadline. API redirects and 4xx/5xx responses are not followed or automatically replayed. Response IDs are bound to the requested operation. All requests and polls use `context.Context` for cancellation.

## Webhooks

An owner-created key with `webhooks.manage` can manage account-wide endpoint
subscriptions with `CreateWebhook`, `ListWebhooks`, `GetWebhook`, `RevokeWebhook`,
`UpdateWebhook`, `RotateWebhookSecret`, `TestWebhook`, delivery-history, and
`RedeliverWebhook`. `DeleteWebhook` remains a compatibility alias for `RevokeWebhook`.
Store each returned one-time signing secret outside source control.

```go
verifier, err := client.NewWebhookVerifier(map[string]string{
    signingKeyID: signingSecret,
})
if err != nil { return err }
if err = verifier.Verify(request.Header, rawRequestBody); err != nil {
    return err
}
event, err := client.ParseWebhookEvent(rawRequestBody)
```

Verification uses exact raw bytes, five-minute timestamp tolerance, rotation
keys, and `hmac.Equal`. Persist and deduplicate `event.EventID` before business
processing. Notifications contain metadata only; retrieve the encrypted result
with the existing authenticated client and decrypt it with the retained Caller
key.

## Schema-4 caller

```go
protected, err := store.NewEncryptedFile(".kliques/caller.json", passphrase)
caller, err := crypto.NewCaller(identity, protected, crypto.ResolverClient{
    Client: discovery, Account: accountID, BridgeID: bridgeID, Operation: "chat",
})
api, err := client.New(client.Options{
    BaseURL: origin, APIKey: apiKey, Crypto: caller,
})
job, err := api.SubmitPlaintext(ctx, client.PlaintextSubmission{
    Content: prompt,
    Requirements: client.JobRequirements{Operation: "chat"},
})
```

The caller validates private identity key encodings and key-pair relations before use, exact one-to-one admitted recipient/wrap matching, recipient signatures, canonical protected JSON, key IDs, capability/preparation binding, encrypted-message commitments, HPKE sender authentication, replay intent and continuation state. Keep the protected store passphrase and identity private. `EncryptedFile` passphrases must contain at least 32 bytes.

Use a dedicated protected store per Caller. `RotatePassphrase` re-encrypts atomically. Never copy plaintext state from the store into logs.

## MCP adapter

The public `mcp` package exposes `kliques_capabilities`, `kliques_submit_job`,
`kliques_get_job`, `kliques_get_result`, and `kliques_cancel_job`. It accepts an
`mcp.Operations` implementation, so credentials and cryptographic setup remain in
customer-owned code. The transport is local stdio NDJSON only: request frames are
limited to 512 KiB, prompts to 256 KiB of UTF-8, and each session retains at most
1,024 live attempt mappings with deterministic oldest-entry eviction. Tool
failures expose only stable, recognized public Kliques codes and retry guidance.

Applications may embed the adapter directly:

```go
server := mcp.NewAdapter(api)
response := server.HandleContext(ctx, request)
```

Or serve it through an injected bootstrap:

```go
err := mcp.RunStdioBootstrap(ctx, func(ctx context.Context) (mcp.Operations, error) {
    return createCustomerKliquesClient(ctx)
}, os.Stdin, os.Stdout)
```

The stdio command loads a customer-built Go plugin from
`KLIQUES_MCP_BOOTSTRAP_MODULE`. The plugin must export `CreateKliquesClient`,
accepting no arguments or `context.Context` and returning an `mcp.Operations`
implementation, optionally followed by an `error`. Build it with the same Go
version and matching SDK dependency as the command:

```sh
go build -buildmode=plugin -o customer-bootstrap.so ./path/to/bootstrap
go build -o kliques-mcp ./cmd/kliques-mcp
KLIQUES_MCP_BOOTSTRAP_MODULE="$PWD/customer-bootstrap.so" ./kliques-mcp
```

The bootstrap owns protected credentials, the local identity/store, reviewed
cryptographic adapter, and configured client. API keys must not be passed as MCP
tool arguments or process arguments. Decrypted output from
`kliques_get_result` is released to the MCP host, which must be trusted because it
may forward the output to a model provider or transcript.

## Minimal console app

See the [runnable minimal Go console guide](examples/minimal/README.md) and [copyable `main.go`](examples/minimal/main.go). It covers `go.mod`/imports, credentials and origin, protected identity/store persistence, capability selection, encrypted submission, status/result recovery and decryption, and typed errors. Start offline with `go run ./examples/minimal help` or `go run ./examples/minimal init`; the guide distinguishes local commands from operations that contact the configured origin.

## Reference CLI

```sh
go run ./cmd/kliques-reference init
# Requires KLIQUES_STORE_PASSPHRASE

go run ./cmd/kliques-reference capabilities
go run ./cmd/kliques-reference prove <enrollment-id> # Optional legacy flow
go run ./cmd/kliques-reference submit "Hello from Go"
go run ./cmd/kliques-reference status <job-id>
go run ./cmd/kliques-reference result <job-id>
go run ./cmd/kliques-reference cancel <job-id>
```

If a submission wait times out or the process restarts, use the accepted job ID to
retrieve its current status or decrypt its available result without resubmitting.
`status` and `cancel` print the job JSON; `result` prints decrypted plaintext and
requires the same protected identity and response keys from the original submission.
`cancel` requests cancellation of an existing job and does not submit a new one.
All three commands require a job UUID. Status and cancellation need an API key but
not a local Caller identity or protected store when the key is in the environment;
result also needs the protected-store passphrase and the selected account ID (from
the environment or the protected store).

Set `KLIQUES_API_ORIGIN` to `https://api.kliques.com` (without `/external/v1`). Environment: `KLIQUES_STORE_PATH`, `KLIQUES_STORE_PASSPHRASE`, `KLIQUES_API_ORIGIN`, `KLIQUES_API_KEY`, `KLIQUES_ACCOUNT_ID`, `KLIQUES_BRIDGE_ID`, `KLIQUES_PROMPT_FILE`, `KLIQUES_TIMEOUT_SECONDS`, and `KLIQUES_CONVERSATION_HANDLE`.

## Validation

```sh
./validate-local.sh
./package-smoke.sh
```

`package-smoke.sh` builds the reference and MCP commands twice with fresh Go build caches, `-trimpath`, `-buildvcs=false`, and a fixed offline environment. It rejects any byte-level or checksum-manifest difference between passes, smoke-tests both commands, and retains normalized module-graph, CycloneDX SBOM, target, and checksum evidence under `.build/release`. These are validation artifacts only; the workflow does not publish them.

Tests include independent schema-4 fixture conformance, tamper rejection, Ed25519 verification, HPKE/interoperability round trips, immutable retries/replay, persisted-result recovery and historical/concurrent result reads, cancellation, polling bounds, continuation validation, encrypted store CAS/rotation/permissions, and MCP dispatch, Unicode framing, limits, idempotency, secure error, and race coverage. The repository fixture is read from `test/fixtures/conversation_phase0_interop.json` and is not copied or modified. `validate-local.sh` generates `.build/go-generated-schema4-vector.json` with `go run ./tests/interop generate <path>` and independently validates it, or any producer's standardized vector, with `go run ./tests/interop validate <path>`. All generated artifacts remain under `sdk/go`.

## Image chat

The optional `image-chat` operation accepts text plus 1–4 JPEG, PNG or WebP images and returns text. It requires an eligible frozen schema-4 Bridge with `textInput,imageInput,textOutput`; text-only `chat` is unchanged. Supported SDK implementation: this Go source; no publication or live external qualification is claimed here. The Go decoder fully decodes JPEG/PNG/WebP, strips EXIF (without converting formats or forwarding filenames), and bounds each sanitized input to 10 MiB, 8,192 pixels per edge and 40 MP. Aggregate ciphertext is limited to 40 MiB; the Server also limits active staged preparations to eight per Caller session.

```go
image, err := os.ReadFile("synthetic.png")
if err != nil { return err }
job, err := api.SubmitPlaintext(ctx, client.PlaintextSubmission{
    Content: "Describe this image", Images: []client.ImageInput{{Bytes: image}},
    Requirements: client.JobRequirements{Operation: "image-chat"},
    MaxTransportRetries: 2, MaxRetryDuration: 30*time.Second,
})
if err != nil { return err }
answer, err := api.WaitForDecryptedResult(ctx, job.JobID, client.WaitOptions{Timeout: 2*time.Minute})
// Later, use the same protected Caller/store and conversation handle; no image is needed.
followup, err := api.SubmitPlaintext(ctx, client.PlaintextSubmission{
    ConversationHandle: job.ConversationHandle, Content: "What was in the image?",
    Requirements: client.JobRequirements{Operation: "image-chat"},
})
```

Use `StageAttachment` and `DeleteAttachment` for explicit attachment lifecycle operations; the high-level call stages all images before encrypted admission. Attachment ciphertext is encrypted once with AES-256-GCM and each eligible frozen Bridge receives an HPKE data-key wrap; raw images, nonces and keys are never sent as clear routing metadata. Preserve the submission ID, protected store and ciphertext on retries; a changed prompt or image must use a new submission. If admission observation times out, use `GetJob`/`GetDecryptedResult` with the accepted job ID, not a new logical submission. A vision-required conversation never silently downgrades or retargets. Check typed `client.APIError.Problem.Code` for errors such as `no_eligible_bridge`, `operation_not_released`, `attachment_limit_exceeded`, and `attachment_binding_invalid`.

Runnable reference commands (local synthetic sample generation requires no credentials):

```sh
go run ./examples/image-chat fixture synthetic.png
# With configured origin, API key, account and protected Caller:
go run ./cmd/kliques-reference image synthetic.png "Describe the image"
go run ./cmd/kliques-reference continue <conversation-handle> "What did it show?"
```
