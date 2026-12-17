package reference

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/kliques/kliques-go/client"
	kcrypto "github.com/kliques/kliques-go/crypto"
	"github.com/kliques/kliques-go/store"
)

const testJob = "12345678-1234-1234-1234-000000000010"
const testSubmission = "12345678-1234-1234-1234-000000000011"
const testPassphrase = "a protected reference test passphrase with 32 bytes"

func setup(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "store.json")
	t.Setenv("KLIQUES_STORE_PATH", path)
	t.Setenv("KLIQUES_STORE_PASSPHRASE", testPassphrase)
	t.Setenv("KLIQUES_API_KEY", "reference-test-key")
	t.Setenv("KLIQUES_ACCOUNT_ID", "test-account")
	t.Setenv("KLIQUES_BRIDGE_ID", "")
	return path
}

func run(t *testing.T, args ...string) (string, string, error) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	err := Run(context.Background(), args, &stdout, &stderr)
	return stdout.String(), stderr.String(), err
}

func TestHelpAndJobIDValidation(t *testing.T) {
	for _, args := range [][]string{{}, {"-h"}, {"--help"}, {"help"}} {
		stdout, stderr, err := run(t, args...)
		if err != nil || stderr != "" {
			t.Fatalf("%v: %v %q", args, err, stderr)
		}
		for _, command := range []string{"status <job-id>", "result <job-id>", "cancel <job-id>"} {
			if !strings.Contains(stdout, command) {
				t.Fatalf("help missing %q: %s", command, stdout)
			}
		}
	}
	for _, command := range []string{"status", "result", "cancel"} {
		for _, args := range [][]string{{command}, {command, "bad"}, {command, ""}, {command, testJob, "extra"}, {command, "12345678-1234-1234-1234-00000000001g"}, {command, "../jobs"}} {
			stdout, stderr, err := run(t, args...)
			if err == nil || stdout != "" || stderr != "" || (!strings.Contains(err.Error(), "job-id") && !strings.Contains(err.Error(), "job ID")) {
				t.Fatalf("%v: stdout=%q stderr=%q err=%v", args, stdout, stderr, err)
			}
		}
	}
}

func TestStatusAndCancelUseExistingJobWithoutIdentity(t *testing.T) {
	setup(t)
	var calls []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, r.Method+" "+r.URL.Path)
		if r.Header.Get("Authorization") != "Bearer reference-test-key" {
			t.Errorf("authorization: %q", r.Header.Get("Authorization"))
		}
		state := client.JobRunning
		if r.Method == http.MethodPost {
			state = client.JobCancelled
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(client.JobView{JobID: testJob, SubmissionID: testSubmission, ConversationHandle: testSubmission, State: state, UpdatedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), PollAfterMilliseconds: 250})
	}))
	defer server.Close()
	t.Setenv("KLIQUES_API_ORIGIN", server.URL)
	for _, tc := range []struct {
		command string
		state   client.JobState
	}{{"status", client.JobRunning}, {"cancel", client.JobCancelled}} {
		stdout, stderr, err := run(t, tc.command, testJob)
		if err != nil || stderr != "" {
			t.Fatalf("%s: %v %q", tc.command, err, stderr)
		}
		var job client.JobView
		if err := json.Unmarshal([]byte(stdout), &job); err != nil || job.JobID != testJob || job.SubmissionID != testSubmission || job.ConversationHandle != testSubmission || job.State != tc.state || job.PollAfterMilliseconds != 250 {
			t.Fatalf("%s: %+v %v", tc.command, job, err)
		}
	}
	if !reflect.DeepEqual(calls, []string{"GET /external/v1/jobs/" + testJob, "POST /external/v1/jobs/" + testJob + "/cancel"}) {
		t.Fatalf("requests: %v", calls)
	}
	if _, err := os.Stat(os.Getenv("KLIQUES_STORE_PATH")); !os.IsNotExist(err) {
		t.Fatalf("identity unexpectedly created: %v", err)
	}
	t.Setenv("KLIQUES_STORE_PASSPHRASE", "")
	for _, command := range []string{"status", "cancel"} {
		if _, _, err := run(t, command, testJob); err != nil {
			t.Fatalf("%s with environment API key: %v", command, err)
		}
	}
	if _, _, err := run(t, "result", testJob); err == nil || !strings.Contains(err.Error(), "KLIQUES_STORE_PASSPHRASE") {
		t.Fatalf("result without protected store: %v", err)
	}
}

func TestResultUsesProtectedKeysAfterRestart(t *testing.T) {
	path := setup(t)
	identity, encrypted := seedResult(t, path)
	t.Setenv("KLIQUES_ACCOUNT_ID", "")
	var calls []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, r.Method+" "+r.URL.Path)
		if r.Header.Get("Authorization") != "Bearer reference-test-key" {
			t.Errorf("authorization: %q", r.Header.Get("Authorization"))
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(encrypted)
	}))
	defer server.Close()
	t.Setenv("KLIQUES_API_ORIGIN", server.URL)
	stdout, stderr, err := run(t, "result", testJob)
	if err != nil || stdout != "decrypted from protected state\n" || stderr != "" {
		t.Fatalf("stdout=%q stderr=%q err=%v", stdout, stderr, err)
	}
	if !reflect.DeepEqual(calls, []string{"GET /external/v1/jobs/" + testJob + "/result"}) {
		t.Fatalf("requests: %v", calls)
	}
	protected, err := store.NewEncryptedFile(path, testPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	raw, found, err := protected.Get(context.Background(), identityKey)
	if err != nil || !found {
		t.Fatalf("identity: %t %v", found, err)
	}
	var storedIdentity kcrypto.PrivateIdentity
	if err := json.Unmarshal([]byte(raw), &storedIdentity); err != nil || storedIdentity != identity {
		t.Fatalf("identity changed: %v", err)
	}
	_, found, err = protected.Get(context.Background(), "schema4.conversation."+testSubmission)
	if err != nil || !found {
		t.Fatalf("conversation not settled: %t %v", found, err)
	}
}

func TestResultErrorsDoNotLeakCiphertext(t *testing.T) {
	path := setup(t)
	var calls int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/external/v1/jobs/"+testJob || strings.HasSuffix(r.URL.Path, "/cancel") {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"title":"missing","status":404,"detail":"not found","code":"job_not_found"}`))
			return
		}
		_ = json.NewEncoder(w).Encode(client.EncryptedResult{JobID: testJob, Envelope: client.EncryptedEnvelope{Version: "4.0", Ciphertext: "secret-ciphertext", CiphertextSHA256: "invalid"}})
	}))
	defer server.Close()
	t.Setenv("KLIQUES_API_ORIGIN", server.URL)
	stdout, _, err := run(t, "result", testJob)
	if err == nil || !strings.Contains(err.Error(), "Caller identity") || stdout != "" || calls != 0 {
		t.Fatalf("stdout=%q calls=%d err=%v", stdout, calls, err)
	}
	protected, err := store.NewEncryptedFile(path, testPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	identity, err := kcrypto.GenerateIdentity("test", "test")
	if err != nil {
		t.Fatal(err)
	}
	put(t, protected, identityKey, identity)
	stdout, _, err = run(t, "result", testJob)
	if err == nil || !strings.Contains(err.Error(), "invalid schema-4 result envelope") || stdout != "" || calls != 1 {
		t.Fatalf("stdout=%q calls=%d err=%v", stdout, calls, err)
	}
	for _, command := range []string{"status", "cancel"} {
		stdout, _, err = run(t, command, testJob)
		apiError, ok := err.(*client.APIError)
		if !ok || apiError.Problem.Code != "job_not_found" || stdout != "" {
			t.Fatalf("%s: stdout=%q err=%v", command, stdout, err)
		}
	}
}

func put(t *testing.T, s *store.EncryptedFile, key string, value any) {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Set(context.Background(), key, string(data)); err != nil {
		t.Fatal(err)
	}
}

func seedResult(t *testing.T, path string) (kcrypto.PrivateIdentity, client.EncryptedResult) {
	t.Helper()
	protected, err := store.NewEncryptedFile(path, testPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	identity, err := kcrypto.GenerateIdentity("test", "test")
	if err != nil {
		t.Fatal(err)
	}
	bridge, err := kcrypto.GenerateIdentity("bridge", "bridge")
	if err != nil {
		t.Fatal(err)
	}
	callerContent, err := kcrypto.GenerateX25519()
	if err != nil {
		t.Fatal(err)
	}
	bridgeContent, err := kcrypto.GenerateX25519()
	if err != nil {
		t.Fatal(err)
	}
	put(t, protected, identityKey, identity)
	if err := protected.Set(context.Background(), accountKey, "test-account"); err != nil {
		t.Fatal(err)
	}
	if err := protected.Set(context.Background(), apiKeyKey, "reference-test-key"); err != nil {
		t.Fatal(err)
	}
	scope := kcrypto.Scope{DeploymentID: "deployment", AccountID: "test-account", CallerID: identity.CallerKeyID, ConversationID: testSubmission}
	callerRecord := record(t, scope, identity, "caller", identity.CallerKeyID, callerContent.Public, false)
	bridgeRecord := record(t, scope, bridge, "bridge", "bridge-a", bridgeContent.Public, true)
	records := []kcrypto.RecipientRecord{callerRecord, bridgeRecord}
	bridgeRaw, err := kcrypto.CanonicalJSON(bridgeRecord.Record)
	if err != nil {
		t.Fatal(err)
	}
	prep := client.JobPreparation{SchemaVersion: "4.0", DeploymentID: scope.DeploymentID, AccountID: scope.AccountID, ConversationID: testSubmission, PreparationID: testSubmission, PromptMessageID: "prompt", CompletionMessageID: "completion", PromptSequence: 1, CompletionSequence: 2, ExpectedPriorHead: "prior", BridgeID: "bridge-a", SignedRecord: string(bridgeRaw), SignedRecordSignature: bridgeRecord.Signature}
	priorHead := hash(t, "prior")
	put(t, protected, "schema4.submission."+testSubmission, map[string]any{"version": "4.0", "content_private": kcrypto.Encode(callerContent.Private), "content_public": kcrypto.Encode(callerContent.Public), "preparation": prep, "records": records, "prompt_head": priorHead})
	if err := protected.Set(context.Background(), "schema4.job."+testJob, testSubmission); err != nil {
		t.Fatal(err)
	}
	message := completion(t, scope, prep, records, bridge, priorHead)
	ciphertext := kcrypto.Encode(mustJSON(t, message))
	sum := sha256.Sum256([]byte(ciphertext))
	return identity, client.EncryptedResult{JobID: testJob, ResultID: "result", Envelope: client.EncryptedEnvelope{Version: "4.0", Ciphertext: ciphertext, CiphertextSHA256: hex.EncodeToString(sum[:])}}
}

func record(t *testing.T, scope kcrypto.Scope, identity kcrypto.PrivateIdentity, kind, id string, content []byte, stable bool) kcrypto.RecipientRecord {
	t.Helper()
	row := map[string]any{"domain": "kliques-conversation-slice-recipient-v1", "kind": kind, "identity_id": id, "version": 1, "content_public": kcrypto.Encode(content), "content_key_id": keyID(t, content), "authentication_public": identity.AuthenticationPublic, "authentication_key_id": hash(t, map[string]any{"crv": "X25519", "kty": "OKP", "x": identity.AuthenticationPublic}), "signing_public": identity.SigningPublic, "signing_key_id": identity.SigningKeyID}
	if stable {
		row["domain"] = "kliques-conversation-bridge-key-record-v1"
	} else {
		for k, v := range scope.Map() {
			row[k] = v
		}
	}
	data, err := kcrypto.CanonicalJSON(row)
	if err != nil {
		t.Fatal(err)
	}
	seed, err := kcrypto.Decode(identity.SigningPrivate, 32)
	if err != nil {
		t.Fatal(err)
	}
	return kcrypto.RecipientRecord{Record: row, Signature: kcrypto.Encode(ed25519.Sign(ed25519.NewKeyFromSeed(seed), data))}
}

func completion(t *testing.T, scope kcrypto.Scope, prep client.JobPreparation, records []kcrypto.RecipientRecord, bridge kcrypto.PrivateIdentity, head string) kcrypto.ProtectedMessage {
	t.Helper()
	context := scope.Map()
	for k, v := range map[string]any{"domain": "kliques-conversation-slice-body-v1", "schema": "4.0", "body_algorithm": "AES-256-GCM", "turn_id": prep.PreparationID, "message_id": prep.CompletionMessageID, "sequence": 2, "role": "assistant", "sender_id": "bridge-a", "sender_kind": "bridge", "sender_key_id": bridge.SigningKeyID, "recipient_set_hash": hash(t, map[string]any{"domain": "kliques-conversation-slice-snapshot-v1", "membership_version": 1, "recipients": records}), "prior_head": head} {
		context[k] = v
	}
	contextBytes, err := kcrypto.CanonicalJSON(context)
	if err != nil {
		t.Fatal(err)
	}
	dek, nonce := []byte("01234567890123456789012345678901"), []byte("012345678901")
	block, err := aes.NewCipher(dek)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	body := gcm.Seal(nil, nonce, []byte("decrypted from protected state"), contextBytes)
	private, err := kcrypto.Decode(bridge.AuthenticationPrivate, 32)
	if err != nil {
		t.Fatal(err)
	}
	rows := []kcrypto.ProtectedRecipient{}
	wraps := map[string]any{}
	for i, record := range records {
		row := record.Record
		kind, id, key := fmt.Sprint(row["kind"]), fmt.Sprint(row["identity_id"]), fmt.Sprint(row["content_key_id"])
		public, err := kcrypto.Decode(fmt.Sprint(row["content_public"]), 32)
		if err != nil {
			t.Fatal(err)
		}
		aad, err := kcrypto.CanonicalJSON(map[string]any{"domain": "kliques-conversation-slice-wrap-v1", "message_context": context, "recipient_id": id, "recipient_kind": kind, "content_key_id": key})
		if err != nil {
			t.Fatal(err)
		}
		enc, ct, err := kcrypto.HPKESeal(public, private, dek, aad)
		if err != nil {
			t.Fatal(err)
		}
		wrap := kcrypto.Encode(enc) + "." + kcrypto.Encode(ct)
		wrapHash := hash(t, wrap)
		rows = append(rows, kcrypto.ProtectedRecipient{RecipientKind: kind, RecipientID: id, ContentKeyID: key, Wrap: wrap, WrapHash: wrapHash, Ordinal: i})
		wraps[kind+":"+id+":"+key] = wrapHash
	}
	commitment, err := kcrypto.CanonicalJSON(map[string]any{"domain": "kliques-conversation-slice-envelope-v1", "context": context, "nonce": kcrypto.Encode(nonce), "body_hash": kcrypto.HashBytes(body), "wrap_hashes": wraps})
	if err != nil {
		t.Fatal(err)
	}
	seed, err := kcrypto.Decode(bridge.SigningPrivate, 32)
	if err != nil {
		t.Fatal(err)
	}
	return kcrypto.ProtectedMessage{MessageID: prep.CompletionMessageID, Sequence: 2, Role: "assistant", SenderKind: "bridge", SenderID: "bridge-a", SenderKeyID: bridge.SigningKeyID, ProtectedContext: kcrypto.Encode(contextBytes), Nonce: kcrypto.Encode(nonce), Body: kcrypto.Encode(body), BodyHash: kcrypto.HashBytes(body), SenderCommitment: kcrypto.Encode(commitment), SenderSignature: kcrypto.Encode(ed25519.Sign(ed25519.NewKeyFromSeed(seed), commitment)), Recipients: rows}
}

func mustJSON(t *testing.T, value any) []byte {
	t.Helper()
	b, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func hash(t *testing.T, value any) string {
	t.Helper()
	h, err := kcrypto.HashJSON(value)
	if err != nil {
		t.Fatal(err)
	}
	return h
}
func keyID(t *testing.T, public []byte) string {
	t.Helper()
	id, err := kcrypto.KeyID(kcrypto.Encode(public))
	if err != nil {
		t.Fatal(err)
	}
	return id
}
