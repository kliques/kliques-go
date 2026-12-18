package reference

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/kliques/kliques-go/client"
	kcrypto "github.com/kliques/kliques-go/crypto"
	"github.com/kliques/kliques-go/store"
)

const identityKey = "caller.identity"
const accountKey = "caller.account-id"
const apiKeyKey = "api-key"
const defaultOrigin = "https://api.kliques.com"

func Run(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(stdout, `Usage: kliques-reference <command> [argument...]
Commands:
  init                         Generate and protect Caller identity
  capabilities                 List safe eligible text and image capabilities
  prove <enrollment-id>        Optional legacy Caller enrollment proof
  submit <prompt>              Encrypt, submit, poll, and decrypt one job
  image <path> <prompt>        Submit one image and decrypt text; repeat --image for up to four
  continue <handle> <prompt>   Continue a vision-required conversation with text
  status <job-id>              Retrieve the current job status without submission
  result <job-id>              Retrieve and decrypt a result without submission
  cancel <job-id>              Request cancellation of an existing job
Environment: KLIQUES_STORE_PASSPHRASE, KLIQUES_STORE_PATH, KLIQUES_API_ORIGIN, KLIQUES_API_KEY, KLIQUES_ACCOUNT_ID, KLIQUES_BRIDGE_ID, KLIQUES_PROMPT_FILE, KLIQUES_TIMEOUT_SECONDS, KLIQUES_CONVERSATION_HANDLE`)
		return nil
	}
	switch args[0] {
	case "status", "result", "cancel":
		if len(args) != 2 {
			return fmt.Errorf("usage: kliques-reference %s <job-id>", args[0])
		}
		if !validJobID(args[1]) {
			return errors.New("invalid job ID: expected a UUID")
		}
		if args[0] != "result" && os.Getenv("KLIQUES_API_KEY") != "" {
			if args[0] == "status" {
				return status(ctx, nil, args[1], stdout)
			}
			return cancel(ctx, nil, args[1], stdout)
		}
	}
	passphrase := os.Getenv("KLIQUES_STORE_PASSPHRASE")
	if passphrase == "" {
		return errors.New("set KLIQUES_STORE_PASSPHRASE")
	}
	protected, err := store.NewEncryptedFile(env("KLIQUES_STORE_PATH", ".kliques/reference-store.json"), passphrase)
	if err != nil {
		return err
	}
	switch args[0] {
	case "init":
		return initStore(ctx, protected, stdout, stderr)
	case "capabilities":
		return capabilities(ctx, protected, stdout)
	case "prove":
		if len(args) != 2 {
			return errors.New("usage: kliques-reference prove <enrollment-id>")
		}
		return prove(ctx, protected, args[1], stdout, stderr)
	case "submit":
		return submit(ctx, protected, args[1:], stdout, stderr)
	case "image", "continue":
		return imageCommand(ctx, protected, args, stdout, stderr)
	case "status":
		return status(ctx, protected, args[1], stdout)
	case "result":
		return result(ctx, protected, args[1], stdout)
	case "cancel":
		return cancel(ctx, protected, args[1], stdout)
	default:
		return fmt.Errorf("unknown command: %s", args[0])
	}
}
func initStore(ctx context.Context, s *store.EncryptedFile, stdout, stderr io.Writer) error {
	_, exists, err := s.Get(ctx, identityKey)
	if err != nil {
		return err
	}
	if exists {
		return errors.New("a Caller identity already exists in this protected store")
	}
	identity, err := kcrypto.GenerateIdentity(env("KLIQUES_CALLER_NAME", "Go reference caller"), env("KLIQUES_CALLER_DESCRIPTION", "Local Kliques Go SDK reference application"))
	if err != nil {
		return err
	}
	data, err := json.Marshal(identity)
	if err != nil {
		return err
	}
	if err = s.Set(ctx, identityKey, string(data)); err != nil {
		return err
	}
	if account := os.Getenv("KLIQUES_ACCOUNT_ID"); account != "" {
		if err = s.Set(ctx, accountKey, account); err != nil {
			return err
		}
	}
	public := map[string]any{"authentication_public": identity.AuthenticationPublic, "caller_key_id": identity.CallerKeyID, "signing_public": identity.SigningPublic, "signing_key_id": identity.SigningKeyID, "name": identity.Name, "description": identity.Description}
	encoded, err := json.Marshal(public)
	if err != nil {
		return err
	}
	fmt.Fprintln(stdout, string(encoded))
	fmt.Fprintln(stderr, "Local crypto identity is ready. Create an account API key in the developer portal.")
	return nil
}
func prove(ctx context.Context, s *store.EncryptedFile, enrollmentID string, stdout, stderr io.Writer) error {
	identity, err := loadIdentity(ctx, s)
	if err != nil {
		return err
	}
	enrollment, err := client.NewCallerEnrollmentClient(client.CallerEnrollmentOptions{
		BaseURL: env("KLIQUES_API_ORIGIN", defaultOrigin),
		Signer:  identity,
	})
	if err != nil {
		return err
	}
	proof, err := enrollment.Prove(ctx, enrollmentID)
	if err != nil {
		return err
	}
	data, err := json.Marshal(proof)
	if err != nil {
		return err
	}
	fmt.Fprintln(stdout, string(data))
	fmt.Fprintln(stderr, "Legacy Caller enrollment proof completed. Account API keys do not require enrollment.")
	return nil
}

func capabilities(ctx context.Context, s *store.EncryptedFile, stdout io.Writer) error {
	c, err := newClient(ctx, s, nil)
	if err != nil {
		return err
	}
	response, err := c.Capabilities(ctx)
	if err != nil {
		return err
	}
	rows := []map[string]any{}
	for _, cap := range response.Capabilities {
		if cap.JobProtocolVersion == kcrypto.SchemaVersion && (cap.Operation == "chat" || cap.Operation == "image-chat") && contains(cap.InputModalities, "text") && contains(cap.OutputModalities, "text") {
			rows = append(rows, map[string]any{"operation": cap.Operation, "bridge_id": cap.BridgeID, "model": cap.Model})
		}
	}
	data, err := json.Marshal(rows)
	if err != nil {
		return err
	}
	fmt.Fprintln(stdout, string(data))
	return nil
}
func submit(ctx context.Context, s *store.EncryptedFile, args []string, stdout, stderr io.Writer) error {
	prompt := strings.Join(args, " ")
	if file := os.Getenv("KLIQUES_PROMPT_FILE"); file != "" {
		data, err := os.ReadFile(file)
		if err != nil {
			return err
		}
		prompt = string(data)
	}
	if strings.TrimSpace(prompt) == "" {
		return errors.New("provide a nonempty prompt")
	}
	c, discovery, err := newCallerClient(ctx, s)
	if err != nil {
		return err
	}
	conversation := os.Getenv("KLIQUES_CONVERSATION_HANDLE")
	target := ""
	if conversation == "" {
		caps, e := discovery.Capabilities(ctx)
		if e != nil {
			return e
		}
		cap, e := kcrypto.SelectCapability(caps.Capabilities, os.Getenv("KLIQUES_BRIDGE_ID"), "chat")
		if e != nil {
			return e
		}
		target = cap.BridgeID
	}
	job, err := c.SubmitPlaintext(ctx, client.PlaintextSubmission{Content: prompt, Requirements: client.JobRequirements{Operation: "chat", TargetBridgeID: target, Capabilities: []string{"textInput", "textOutput"}}, ConversationHandle: conversation, MaxTransportRetries: 2, MaxRetryDuration: 30 * time.Second})
	if err != nil {
		return err
	}
	shown := job.ConversationHandle
	if shown == "" {
		shown = job.SubmissionID
	}
	fmt.Fprintf(stderr, "Accepted job %s in conversation %s.\n", job.JobID, shown)
	seconds, _ := strconv.Atoi(env("KLIQUES_TIMEOUT_SECONDS", "120"))
	result, err := c.WaitForDecryptedResult(ctx, job.JobID, client.WaitOptions{Timeout: time.Duration(seconds) * time.Second, MaximumPollDelay: 10 * time.Second})
	if err != nil {
		return err
	}
	fmt.Fprintln(stdout, result)
	return nil
}
func status(ctx context.Context, s *store.EncryptedFile, id string, stdout io.Writer) error {
	c, err := newClient(ctx, s, nil)
	if err != nil {
		return err
	}
	job, err := c.GetJob(ctx, id)
	if err != nil {
		return err
	}
	return writeJSON(stdout, job)
}
func result(ctx context.Context, s *store.EncryptedFile, id string, stdout io.Writer) error {
	c, _, err := newCallerClient(ctx, s)
	if err != nil {
		return err
	}
	encrypted, err := c.GetResult(ctx, id)
	if err != nil {
		return err
	}
	plaintext, err := c.DecryptResult(ctx, encrypted)
	if err != nil {
		return err
	}
	fmt.Fprintln(stdout, plaintext)
	return nil
}
func cancel(ctx context.Context, s *store.EncryptedFile, id string, stdout io.Writer) error {
	c, err := newClient(ctx, s, nil)
	if err != nil {
		return err
	}
	job, err := c.Cancel(ctx, id)
	if err != nil {
		return err
	}
	return writeJSON(stdout, job)
}
func newCallerClient(ctx context.Context, s *store.EncryptedFile) (*client.Client, *client.Client, error) {
	identity, err := loadIdentity(ctx, s)
	if err != nil {
		return nil, nil, err
	}
	account, err := envOrStore(ctx, s, accountKey, "KLIQUES_ACCOUNT_ID", "account ID")
	if err != nil {
		return nil, nil, err
	}
	api, err := envOrStore(ctx, s, apiKeyKey, "KLIQUES_API_KEY", "API key")
	if err != nil {
		return nil, nil, err
	}
	discovery, err := newClient(ctx, s, &api)
	if err != nil {
		return nil, nil, err
	}
	resolver := kcrypto.ResolverClient{Client: discovery, Account: account, BridgeID: os.Getenv("KLIQUES_BRIDGE_ID"), Operation: ""}
	caller, err := kcrypto.NewCaller(identity, s, resolver)
	if err != nil {
		return nil, nil, err
	}
	c, err := newAPIClient(api, caller)
	return c, discovery, err
}
func validJobID(id string) bool {
	if len(id) != 36 || id[8] != '-' || id[13] != '-' || id[18] != '-' || id[23] != '-' {
		return false
	}
	for i := range len(id) {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			continue
		}
		if !strings.ContainsRune("0123456789abcdefABCDEF", rune(id[i])) {
			return false
		}
	}
	return true
}
func writeJSON(stdout io.Writer, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(stdout, string(data))
	return err
}
func newClient(ctx context.Context, s *store.EncryptedFile, api *string) (*client.Client, error) {
	key := ""
	if api != nil {
		key = *api
	} else if s == nil {
		key = os.Getenv("KLIQUES_API_KEY")
	} else {
		var err error
		key, err = envOrStore(ctx, s, apiKeyKey, "KLIQUES_API_KEY", "API key")
		if err != nil {
			return nil, err
		}
	}
	return newAPIClient(key, nil)
}
func newAPIClient(key string, caller client.CallerCrypto) (*client.Client, error) {
	return client.New(client.Options{BaseURL: env("KLIQUES_API_ORIGIN", defaultOrigin), APIKey: key, Crypto: caller, DefaultTimeout: 2 * time.Minute})
}
func loadIdentity(ctx context.Context, s *store.EncryptedFile) (kcrypto.PrivateIdentity, error) {
	raw, found, err := s.Get(ctx, identityKey)
	if err != nil {
		return kcrypto.PrivateIdentity{}, err
	}
	if !found {
		return kcrypto.PrivateIdentity{}, errors.New("the protected store has no Caller identity; run init first")
	}
	var identity kcrypto.PrivateIdentity
	err = json.Unmarshal([]byte(raw), &identity)
	return identity, err
}
func envOrStore(ctx context.Context, s *store.EncryptedFile, key, envKey, name string) (string, error) {
	if value := os.Getenv(envKey); value != "" {
		return value, nil
	}
	value, found, err := s.Get(ctx, key)
	if err != nil {
		return "", err
	}
	if !found {
		return "", fmt.Errorf("the protected store has no %s", name)
	}
	return value, nil
}
func env(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}
func contains(values []string, want string) bool {
	for _, v := range values {
		if v == want {
			return true
		}
	}
	return false
}

func imageCommand(ctx context.Context, s *store.EncryptedFile, args []string, stdout, stderr io.Writer) error {
	c, _, e := newCallerClient(ctx, s)
	if e != nil {
		return e
	}
	o := client.PlaintextSubmission{Requirements: client.JobRequirements{Operation: "image-chat", TargetBridgeID: os.Getenv("KLIQUES_BRIDGE_ID"), Capabilities: []string{"textInput", "imageInput", "textOutput"}}, MaxTransportRetries: 2, MaxRetryDuration: 30 * time.Second}
	if args[0] == "continue" {
		o.Requirements.TargetBridgeID = ""
		if len(args) < 3 || !validJobID(args[1]) {
			return errors.New("usage: kliques-reference continue <handle> <prompt>")
		}
		o.ConversationHandle = args[1]
		o.Content = strings.Join(args[2:], " ")
	} else {
		if len(args) < 3 {
			return errors.New("usage: kliques-reference image <path> <prompt>")
		}
		i := 1
		for i < len(args) {
			if args[i] == "--image" {
				i++
				if i >= len(args) {
					return errors.New("--image requires a path")
				}
			} else if i > 1 {
				break
			}
			b, e := os.ReadFile(args[i])
			if e != nil {
				return e
			}
			o.Images = append(o.Images, client.ImageInput{Bytes: b})
			i++
		}
		if i >= len(args) {
			return errors.New("provide a nonempty prompt")
		}
		o.Content = strings.Join(args[i:], " ")
	}
	if strings.TrimSpace(o.Content) == "" {
		return errors.New("provide a nonempty prompt")
	}
	job, e := c.SubmitPlaintext(ctx, o)
	if e != nil {
		return e
	}
	shown := job.ConversationHandle
	if shown == "" {
		shown = job.SubmissionID
	}
	fmt.Fprintf(stderr, "Accepted job %s in conversation %s.\n", job.JobID, shown)
	seconds, _ := strconv.Atoi(env("KLIQUES_TIMEOUT_SECONDS", "120"))
	answer, e := c.WaitForDecryptedResult(ctx, job.JobID, client.WaitOptions{Timeout: time.Duration(seconds) * time.Second, MaximumPollDelay: 10 * time.Second})
	if e != nil {
		return e
	}
	fmt.Fprintln(stdout, answer)
	return nil
}
