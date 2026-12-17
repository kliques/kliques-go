package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unicode/utf8"

	"github.com/kliques/kliques-go/client"
	kcrypto "github.com/kliques/kliques-go/crypto"
)

const vectorVersion = 1

type vector struct {
	VectorVersion        int                       `json:"vector_version"`
	Producer             string                    `json:"producer"`
	Scope                map[string]string         `json:"scope"`
	Records              []kcrypto.RecipientRecord `json:"records"`
	Message              kcrypto.ProtectedMessage  `json:"message"`
	CallerContentPrivate string                    `json:"caller_content_private"`
	Plaintext            string                    `json:"plaintext"`
}

type fixture struct {
	Scope      map[string]string            `json:"scope"`
	Identities map[string]map[string]string `json:"identities"`
	Recipients []kcrypto.RecipientRecord    `json:"recipients"`
	Messages   []fixtureMessage             `json:"messages"`
}

type fixtureMessage struct {
	Context map[string]any `json:"context"`
}

func main() {
	if len(os.Args) != 3 || os.Args[1] != "generate" && os.Args[1] != "validate" {
		fmt.Fprintln(os.Stderr, "usage: go run ./tests/interop generate <path> | validate <path>")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "generate":
		err = generate(os.Args[2])
	case "validate":
		err = validateFile(os.Args[2])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func generate(path string) error {
	fixturePath, err := findFixture()
	if err != nil {
		return err
	}
	data, err := os.ReadFile(fixturePath)
	if err != nil {
		return fmt.Errorf("read interop fixture: %w", err)
	}
	var f fixture
	if err = decodeJSON(bytes.NewReader(data), &f); err != nil {
		return fmt.Errorf("decode interop fixture: %w", err)
	}
	if len(f.Messages) == 0 {
		return errors.New("interop fixture has no messages")
	}
	scope, err := parseScope(f.Scope)
	if err != nil {
		return err
	}
	context := f.Messages[0].Context
	priorHead, err := contextString(context, "prior_head")
	if err != nil {
		return err
	}
	messageID, err := contextString(context, "message_id")
	if err != nil {
		return err
	}
	turnID, err := contextString(context, "turn_id")
	if err != nil {
		return err
	}
	sequence, ok := integer(context["sequence"])
	if !ok {
		return errors.New("fixture prompt sequence is invalid")
	}
	preparation := client.JobPreparation{
		SchemaVersion:       kcrypto.SchemaVersion,
		DeploymentID:        scope.DeploymentID,
		AccountID:           scope.AccountID,
		ConversationID:      scope.ConversationID,
		PreparationID:       turnID,
		PromptMessageID:     messageID,
		CompletionMessageID: "12345678-1234-1234-1234-000000000012",
		PromptSequence:      int(sequence),
		CompletionSequence:  int(sequence) + 1,
		ExpectedPriorHead:   priorHead,
		BridgeID:            "bridge-a",
	}
	caller, ok := f.Identities["caller"]
	if !ok {
		return errors.New("interop fixture has no caller identity")
	}
	const plaintext = "Go-generated schema-4 interop vector"
	message, err := kcrypto.SealMessage(scope, preparation, f.Recipients, caller["authentication"], caller["signing"], plaintext)
	if err != nil {
		return fmt.Errorf("generate interop message: %w", err)
	}
	value := vector{
		VectorVersion:        vectorVersion,
		Producer:             "go",
		Scope:                f.Scope,
		Records:              f.Recipients,
		Message:              message,
		CallerContentPrivate: caller["content"],
		Plaintext:            plaintext,
	}
	if err = validate(value); err != nil {
		return fmt.Errorf("generated interop vector is invalid: %w", err)
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return fmt.Errorf("encode interop vector: %w", err)
	}
	if err = os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("create vector directory: %w", err)
	}
	encoded = append(encoded, '\n')
	if err = os.WriteFile(path, encoded, 0o600); err != nil {
		return fmt.Errorf("write interop vector: %w", err)
	}
	fmt.Printf("Generated Go interop vector at %s.\n", path)
	return nil
}

func validateFile(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read interop vector: %w", err)
	}
	var value vector
	if err = decodeStrict(bytes.NewReader(data), &value); err != nil {
		return fmt.Errorf("decode interop vector: %w", err)
	}
	if err = validate(value); err != nil {
		return err
	}
	fmt.Printf("Validated %s interop vector from %s.\n", value.Producer, path)
	return nil
}

func validate(value vector) error {
	if value.VectorVersion != vectorVersion {
		return fmt.Errorf("unsupported vector_version %d", value.VectorVersion)
	}
	if value.Producer == "" {
		return errors.New("vector producer is required")
	}
	if value.Plaintext == "" || !utf8.ValidString(value.Plaintext) || len(value.Plaintext) > 256*1024 {
		return errors.New("vector plaintext must be valid UTF-8 and fit within 256 KiB")
	}
	scope, err := parseScope(value.Scope)
	if err != nil {
		return err
	}
	if len(value.Records) == 0 {
		return errors.New("vector records are empty")
	}
	admitted := make(map[string]kcrypto.RecipientRecord, len(value.Records))
	var caller *kcrypto.RecipientRecord
	callerCount := 0
	for i := range value.Records {
		record := &value.Records[i]
		if err = kcrypto.VerifyRecipient(*record, scope); err != nil {
			return fmt.Errorf("record %d: %w", i, err)
		}
		kind, _ := recordString(record.Record, "kind")
		identity, _ := recordString(record.Record, "identity_id")
		keyID, _ := recordString(record.Record, "content_key_id")
		id := kind + ":" + identity + ":" + keyID
		if _, exists := admitted[id]; exists {
			return errors.New("vector records contain a duplicate recipient")
		}
		admitted[id] = *record
		if kind == "caller" && identity == scope.CallerID {
			caller = record
			callerCount++
		}
	}
	if callerCount != 1 {
		return errors.New("vector records must contain exactly one admitted caller")
	}
	callerAuthentication, err := recordString(caller.Record, "authentication_public")
	if err != nil {
		return err
	}
	callerSigning, err := recordString(caller.Record, "signing_public")
	if err != nil {
		return err
	}
	callerSigningKeyID, err := recordString(caller.Record, "signing_key_id")
	if err != nil {
		return err
	}

	contextBytes, err := kcrypto.Decode(value.Message.ProtectedContext, -1)
	if err != nil {
		return fmt.Errorf("protected context: %w", err)
	}
	context, err := decodeObject(contextBytes)
	if err != nil {
		return fmt.Errorf("protected context: %w", err)
	}
	canonicalContext, err := kcrypto.CanonicalJSON(context)
	if err != nil || !bytes.Equal(canonicalContext, contextBytes) {
		return errors.New("protected context is not canonical schema-4 JSON")
	}
	if len(context) != 16 {
		return errors.New("protected context does not contain the 16 schema-4 fields")
	}
	snapshot, err := kcrypto.SnapshotHash(value.Records)
	if err != nil {
		return fmt.Errorf("recipient snapshot: %w", err)
	}
	sequence, sequenceOK := integer(context["sequence"])
	if context["domain"] != "kliques-conversation-slice-body-v1" ||
		context["schema"] != kcrypto.SchemaVersion || context["body_algorithm"] != "AES-256-GCM" ||
		!scopeMatches(context, scope) || context["role"] != "user" || context["sender_kind"] != "caller" ||
		context["sender_id"] != scope.CallerID || context["sender_key_id"] != callerSigningKeyID ||
		context["recipient_set_hash"] != snapshot || !sequenceOK || sequence < 1 {
		return errors.New("protected prompt context is not valid for the vector")
	}
	for _, field := range []string{"turn_id", "message_id", "prior_head"} {
		if _, err = contextString(context, field); err != nil {
			return err
		}
	}
	if value.Message.MessageID != context["message_id"] || int64(value.Message.Sequence) != sequence ||
		value.Message.Role != context["role"] || value.Message.SenderKind != context["sender_kind"] ||
		value.Message.SenderID != context["sender_id"] || value.Message.SenderKeyID != context["sender_key_id"] {
		return errors.New("protected message does not match its signed context")
	}

	body, err := kcrypto.Decode(value.Message.Body, -1)
	if err != nil {
		return fmt.Errorf("message body: %w", err)
	}
	if len(body) <= 16 || len(body) > 256*1024+16 || value.Message.BodyHash != kcrypto.HashBytes(body) {
		return errors.New("message body commitment is invalid")
	}
	nonce, err := kcrypto.Decode(value.Message.Nonce, 12)
	if err != nil {
		return fmt.Errorf("message nonce: %w", err)
	}
	if len(value.Message.Recipients) != len(admitted) {
		return errors.New("recipient wrap count does not match the admitted records")
	}
	wrapHashes := make(map[string]any, len(value.Message.Recipients))
	matched := make(map[string]bool, len(admitted))
	var callerWrap *kcrypto.ProtectedRecipient
	for i := range value.Message.Recipients {
		row := &value.Message.Recipients[i]
		id := row.RecipientKind + ":" + row.RecipientID + ":" + row.ContentKeyID
		record, ok := admitted[id]
		if !ok || matched[id] || row.Ordinal != i || row.RecipientKind != record.Record["kind"] ||
			row.RecipientID != record.Record["identity_id"] || row.ContentKeyID != record.Record["content_key_id"] {
			return errors.New("message recipient wraps do not exactly match the admitted records")
		}
		wrapHash, hashErr := kcrypto.HashJSON(row.Wrap)
		if hashErr != nil || row.WrapHash != wrapHash {
			return errors.New("recipient wrap commitment is invalid")
		}
		pieces := strings.Split(row.Wrap, ".")
		if len(pieces) != 2 {
			return errors.New("malformed recipient HPKE wrap")
		}
		if _, err = kcrypto.Decode(pieces[0], 32); err != nil {
			return fmt.Errorf("recipient wrap encapsulation: %w", err)
		}
		if _, err = kcrypto.Decode(pieces[1], 48); err != nil {
			return fmt.Errorf("recipient wrapped key: %w", err)
		}
		matched[id] = true
		wrapHashes[id] = wrapHash
		if row.RecipientKind == "caller" && row.RecipientID == scope.CallerID {
			callerWrap = row
		}
	}
	if callerWrap == nil || len(matched) != len(admitted) {
		return errors.New("message has no complete caller recipient wrap")
	}
	commitment, err := kcrypto.CanonicalJSON(map[string]any{
		"domain": "kliques-conversation-slice-envelope-v1", "context": context,
		"nonce": value.Message.Nonce, "body_hash": value.Message.BodyHash, "wrap_hashes": wrapHashes,
	})
	if err != nil {
		return fmt.Errorf("build sender commitment: %w", err)
	}
	encodedCommitment, err := kcrypto.Decode(value.Message.SenderCommitment, -1)
	if err != nil || !bytes.Equal(encodedCommitment, commitment) {
		return errors.New("message sender commitment is invalid")
	}
	signature, err := kcrypto.Decode(value.Message.SenderSignature, 64)
	if err != nil {
		return fmt.Errorf("sender signature: %w", err)
	}
	public, err := kcrypto.Decode(callerSigning, 32)
	if err != nil || !ed25519.Verify(ed25519.PublicKey(public), commitment, signature) {
		return errors.New("message sender signature is invalid")
	}

	pieces := strings.Split(callerWrap.Wrap, ".")
	enc, _ := kcrypto.Decode(pieces[0], 32)
	wrapped, _ := kcrypto.Decode(pieces[1], 48)
	private, err := kcrypto.Decode(value.CallerContentPrivate, 32)
	if err != nil {
		return fmt.Errorf("caller content private key: %w", err)
	}
	defer clear(private)
	senderPublic, err := kcrypto.Decode(callerAuthentication, 32)
	if err != nil {
		return fmt.Errorf("caller authentication public key: %w", err)
	}
	aad, err := kcrypto.CanonicalJSON(map[string]any{
		"domain": "kliques-conversation-slice-wrap-v1", "message_context": context,
		"recipient_id": callerWrap.RecipientID, "recipient_kind": callerWrap.RecipientKind,
		"content_key_id": callerWrap.ContentKeyID,
	})
	if err != nil {
		return fmt.Errorf("build wrap AAD: %w", err)
	}
	dek, err := kcrypto.HPKEOpen(private, senderPublic, enc, wrapped, aad)
	if err != nil {
		return errors.New("caller HPKE wrap cannot be opened")
	}
	defer clear(dek)
	if len(dek) != 32 {
		return errors.New("caller HPKE wrap contains an invalid data-encryption key")
	}
	block, err := aes.NewCipher(dek)
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	plaintext, err := gcm.Open(nil, nonce, body, contextBytes)
	if err != nil {
		return errors.New("message body authentication failed")
	}
	defer clear(plaintext)
	if !utf8.Valid(plaintext) || string(plaintext) != value.Plaintext {
		return errors.New("decrypted message does not match vector plaintext")
	}
	return nil
}

func findFixture() (string, error) {
	const relative = "testdata/conversation_phase0_interop.json"
	cwd, err := os.Getwd()
	if err == nil {
		for dir := cwd; ; dir = filepath.Dir(dir) {
			candidate := filepath.Join(dir, relative)
			if _, statErr := os.Stat(candidate); statErr == nil {
				return candidate, nil
			}
			if filepath.Dir(dir) == dir {
				break
			}
		}
	}
	if _, file, _, ok := runtime.Caller(0); ok {
		candidate := filepath.Clean(filepath.Join(filepath.Dir(file), "../..", relative))
		if _, statErr := os.Stat(candidate); statErr == nil {
			return candidate, nil
		}
	}
	return "", errors.New("cannot locate testdata/conversation_phase0_interop.json")
}

func parseScope(values map[string]string) (kcrypto.Scope, error) {
	if len(values) != 4 {
		return kcrypto.Scope{}, errors.New("vector scope must contain exactly four fields")
	}
	var scope kcrypto.Scope
	for key, destination := range map[string]*string{
		"deployment_id": &scope.DeploymentID, "account_id": &scope.AccountID,
		"caller_id": &scope.CallerID, "conversation_id": &scope.ConversationID,
	} {
		value, ok := values[key]
		if !ok || value == "" {
			return kcrypto.Scope{}, fmt.Errorf("vector scope field %q is missing", key)
		}
		*destination = value
	}
	return scope, nil
}

func scopeMatches(context map[string]any, scope kcrypto.Scope) bool {
	for key, want := range scope.Map() {
		if context[key] != want {
			return false
		}
	}
	return true
}

func recordString(record map[string]any, field string) (string, error) {
	value, ok := record[field].(string)
	if !ok || value == "" {
		return "", fmt.Errorf("recipient field %q is missing or invalid", field)
	}
	return value, nil
}

func contextString(context map[string]any, field string) (string, error) {
	value, ok := context[field].(string)
	if !ok || value == "" {
		return "", fmt.Errorf("protected context field %q is missing or invalid", field)
	}
	return value, nil
}

func integer(value any) (int64, bool) {
	switch number := value.(type) {
	case json.Number:
		parsed, err := number.Int64()
		return parsed, err == nil
	case float64:
		parsed := int64(number)
		return parsed, float64(parsed) == number
	case int:
		return int64(number), true
	case int64:
		return number, true
	default:
		return 0, false
	}
}

func decodeObject(data []byte) (map[string]any, error) {
	var value any
	if err := decodeStrict(bytes.NewReader(data), &value); err != nil {
		return nil, err
	}
	object, ok := value.(map[string]any)
	if !ok {
		return nil, errors.New("JSON value is not an object")
	}
	return object, nil
}

func decodeJSON(reader io.Reader, value any) error {
	decoder := json.NewDecoder(reader)
	decoder.UseNumber()
	return finishDecode(decoder, value)
}

func decodeStrict(reader io.Reader, value any) error {
	decoder := json.NewDecoder(reader)
	decoder.UseNumber()
	decoder.DisallowUnknownFields()
	return finishDecode(decoder, value)
}

func finishDecode(decoder *json.Decoder, value any) error {
	if err := decoder.Decode(value); err != nil {
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("multiple JSON values are not allowed")
		}
		return err
	}
	return nil
}

func clear(value []byte) {
	for i := range value {
		value[i] = 0
	}
}
