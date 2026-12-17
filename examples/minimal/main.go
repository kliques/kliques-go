package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"time"

	"github.com/kliques/kliques-go/client"
	kcrypto "github.com/kliques/kliques-go/crypto"
	"github.com/kliques/kliques-go/store"
)

const (
	identityKey   = "minimal.identity"
	accountKey    = "minimal.account"
	defaultOrigin = "https://api.kliques.com"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout, os.Stderr); err != nil {
		var apiErr *client.APIError
		if errors.As(err, &apiErr) {
			fmt.Fprintf(os.Stderr, "Kliques error: status=%d code=%s retry=%s: %s\n", apiErr.Problem.Status, apiErr.Problem.Code, apiErr.Problem.Retry, apiErr)
		} else {
			fmt.Fprintln(os.Stderr, "Error:", err)
		}
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(stdout, "Usage: minimal <init|capabilities|submit <prompt>|status <job-id>|result <job-id>|cancel <job-id>>")
		return nil
	}
	command := args[0]
	switch command {
	case "init", "capabilities":
		if len(args) != 1 {
			return fmt.Errorf("usage: minimal %s", command)
		}
	case "submit":
		if len(args) < 2 || strings.TrimSpace(strings.Join(args[1:], " ")) == "" {
			return errors.New("usage: minimal submit <nonempty prompt>")
		}
	case "status", "result", "cancel":
		if len(args) != 2 || args[1] == "" {
			return fmt.Errorf("usage: minimal %s <job-id>", command)
		}
	default:
		return fmt.Errorf("unknown command: %s", command)
	}

	api, err := client.New(client.Options{BaseURL: env("KLIQUES_API_ORIGIN", defaultOrigin), APIKey: os.Getenv("KLIQUES_API_KEY")})
	if command != "init" && err != nil {
		return fmt.Errorf("configure KLIQUES_API_ORIGIN and KLIQUES_API_KEY: %w", err)
	}
	if command == "status" || command == "cancel" {
		var job client.JobView
		if command == "status" {
			job, err = api.GetJob(ctx, args[1])
		} else {
			job, err = api.Cancel(ctx, args[1])
		}
		if err != nil {
			return err
		}
		return json.NewEncoder(stdout).Encode(job)
	}
	if command == "capabilities" {
		rows, err := api.Capabilities(ctx)
		if err != nil {
			return err
		}
		for _, row := range rows.Capabilities {
			if row.JobProtocolVersion == client.SchemaVersion && contains(row.InputModalities, "text") && contains(row.OutputModalities, "text") {
				fmt.Fprintf(stdout, "%s\t%s\t%s\n", row.Operation, row.BridgeID, row.Model)
			}
		}
		return nil
	}

	passphrase := os.Getenv("KLIQUES_STORE_PASSPHRASE")
	if passphrase == "" {
		return errors.New("set KLIQUES_STORE_PASSPHRASE to at least 32 bytes")
	}
	protected, err := store.NewEncryptedFile(env("KLIQUES_STORE_PATH", ".kliques/minimal.json"), passphrase)
	if err != nil {
		return err
	}
	if command == "init" {
		identity, err := identity(ctx, protected)
		if err != nil {
			return err
		}
		if account := os.Getenv("KLIQUES_ACCOUNT_ID"); account != "" {
			if err := protected.Set(ctx, accountKey, account); err != nil {
				return err
			}
		}
		return json.NewEncoder(stdout).Encode(identity.PublicIdentity())
	}

	identity, err := loadIdentity(ctx, protected)
	if err != nil {
		return err
	}
	account := os.Getenv("KLIQUES_ACCOUNT_ID")
	if account == "" {
		var found bool
		account, found, err = protected.Get(ctx, accountKey)
		if err != nil {
			return err
		}
		if !found || account == "" {
			return errors.New("set KLIQUES_ACCOUNT_ID (or save it with init)")
		}
	}
	bridgeID := os.Getenv("KLIQUES_BRIDGE_ID")
	caller, err := kcrypto.NewCaller(identity, protected, kcrypto.ResolverClient{Client: api, Account: account, BridgeID: bridgeID, Operation: "chat"})
	if err != nil {
		return err
	}
	api, err = client.New(client.Options{BaseURL: env("KLIQUES_API_ORIGIN", defaultOrigin), APIKey: os.Getenv("KLIQUES_API_KEY"), Crypto: caller})
	if err != nil {
		return err
	}
	if command == "result" {
		plaintext, err := api.GetDecryptedResult(ctx, args[1])
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(stdout, plaintext)
		return err
	}

	conversation := os.Getenv("KLIQUES_CONVERSATION_HANDLE")
	if conversation == "" {
		rows, err := api.Capabilities(ctx)
		if err != nil {
			return err
		}
		row, err := kcrypto.SelectCapability(rows.Capabilities, bridgeID, "chat")
		if err != nil {
			return err
		}
		bridgeID = row.BridgeID
	}
	wait := 120 * time.Second
	if raw := os.Getenv("KLIQUES_TIMEOUT_SECONDS"); raw != "" {
		seconds, err := strconv.Atoi(raw)
		if err != nil || seconds <= 0 {
			return errors.New("KLIQUES_TIMEOUT_SECONDS must be a positive integer")
		}
		wait = time.Duration(seconds) * time.Second
	}
	submission := os.Getenv("KLIQUES_SUBMISSION_ID")
	if submission == "" {
		submission = client.NewUUID()
	}
	fmt.Fprintln(stderr, "submission_id="+submission)
	job, err := api.SubmitPlaintext(ctx, client.PlaintextSubmission{
		Content: strings.Join(args[1:], " "), Requirements: client.JobRequirements{Operation: "chat", TargetBridgeID: bridgeID, Capabilities: []string{"textInput", "textOutput"}},
		SubmissionID: submission, ConversationHandle: conversation, MaxTransportRetries: 2, MaxRetryDuration: 30 * time.Second,
	})
	if err != nil {
		return err
	}
	shownConversation := job.ConversationHandle
	if shownConversation == "" {
		shownConversation = job.SubmissionID
	}
	fmt.Fprintf(stderr, "job_id=%s\nconversation_handle=%s\n", job.JobID, shownConversation)
	plaintext, err := api.WaitForDecryptedResult(ctx, job.JobID, client.WaitOptions{Timeout: wait, MaximumPollDelay: 10 * time.Second})
	if err != nil {
		return fmt.Errorf("job %s remains valid; use status or result with this ID: %w", job.JobID, err)
	}
	_, err = fmt.Fprintln(stdout, plaintext)
	return err
}

func identity(ctx context.Context, protected *store.EncryptedFile) (kcrypto.PrivateIdentity, error) {
	if raw, found, err := protected.Get(ctx, identityKey); err != nil {
		return kcrypto.PrivateIdentity{}, err
	} else if found {
		var existing kcrypto.PrivateIdentity
		if err := json.Unmarshal([]byte(raw), &existing); err != nil {
			return kcrypto.PrivateIdentity{}, err
		}
		return existing, kcrypto.ValidatePrivateIdentity(existing)
	}
	created, err := kcrypto.GenerateIdentity("Go minimal caller", "Local Kliques Go SDK minimal application")
	if err != nil {
		return kcrypto.PrivateIdentity{}, err
	}
	raw, err := json.Marshal(created)
	if err != nil {
		return kcrypto.PrivateIdentity{}, err
	}
	committed, err := protected.CompareAndSet(ctx, identityKey, nil, string(raw))
	if err != nil {
		return kcrypto.PrivateIdentity{}, err
	}
	if !committed {
		return loadIdentity(ctx, protected)
	}
	return created, nil
}

func loadIdentity(ctx context.Context, protected *store.EncryptedFile) (kcrypto.PrivateIdentity, error) {
	raw, found, err := protected.Get(ctx, identityKey)
	if err != nil {
		return kcrypto.PrivateIdentity{}, err
	}
	if !found {
		return kcrypto.PrivateIdentity{}, errors.New("no Caller identity; run init first")
	}
	var identity kcrypto.PrivateIdentity
	if err := json.Unmarshal([]byte(raw), &identity); err != nil {
		return kcrypto.PrivateIdentity{}, err
	}
	return identity, kcrypto.ValidatePrivateIdentity(identity)
}

func env(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}

func contains(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}
