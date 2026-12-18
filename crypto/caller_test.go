package crypto

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/kliques/kliques-go/client"
)

type memoryStore struct{ values map[string]string }

func (m *memoryStore) Get(_ context.Context, k string) (string, bool, error) {
	v, ok := m.values[k]
	return v, ok, nil
}
func (m *memoryStore) Set(_ context.Context, k, v string) error { m.values[k] = v; return nil }
func (m *memoryStore) Delete(_ context.Context, k string) error { delete(m.values, k); return nil }

type testResolver struct {
	account                    string
	capability                 client.Capability
	preparation                client.JobPreparation
	resolveCalls, prepareCalls int
}

func (r *testResolver) AccountID() string { return r.account }
func (r *testResolver) Resolve(context.Context, client.EncryptedSubmissionInput) (client.Capability, error) {
	r.resolveCalls++
	return r.capability, nil
}
func (r *testResolver) Prepare(context.Context, client.JobPreparationRequest) (client.JobPreparation, error) {
	r.prepareCalls++
	return r.preparation, nil
}

func TestImmutableSubmissionReplayAndContinuation(t *testing.T) {
	f := loadFixture(t)
	identity, err := GenerateIdentity("state test", "state test")
	if err != nil {
		t.Fatal(err)
	}
	store := &memoryStore{map[string]string{}}
	bridge := f.Recipients[1]
	stable := map[string]any{}
	for k, v := range bridge.Record {
		stable[k] = v
	}
	for _, k := range []string{"deployment_id", "account_id", "caller_id", "conversation_id"} {
		delete(stable, k)
	}
	stable["domain"] = "kliques-conversation-bridge-key-record-v1"
	record, err := CanonicalJSON(stable)
	if err != nil {
		t.Fatal(err)
	}
	signing, err := Decode(f.Identities["bridge-a"]["signing"], 32)
	if err != nil {
		t.Fatal(err)
	}
	signature := Encode(signEd25519(signing, record))
	recordText := string(record)
	submission := "12345678-1234-4234-8234-123456789abc"
	genesis, _ := HashJSON(map[string]any{"domain": "kliques-conversation-slice-genesis-v1", "deployment_id": f.Scope["deployment_id"], "account_id": "synthetic-account", "caller_id": identity.CallerKeyID, "conversation_id": submission})
	prep := client.JobPreparation{SchemaVersion: "4.0", DeploymentID: f.Scope["deployment_id"], AccountID: "synthetic-account", ConversationID: submission, PreparationID: submission, PromptMessageID: "12345678-1234-1234-1234-000000000021", CompletionMessageID: "12345678-1234-1234-1234-000000000022", PromptSequence: 1, CompletionSequence: 2, ExpectedPriorHead: genesis, BridgeID: "bridge-a", SignedRecord: recordText, SignedRecordSignature: signature}
	capability := client.Capability{Operation: "chat", BridgeID: "bridge-a", DecryptionPublic: str(stable["content_public"]), DecryptionKeyID: str(stable["content_key_id"]), AuthenticationPublic: str(stable["authentication_public"]), AuthenticationKeyID: str(stable["authentication_key_id"]), JobProtocolVersion: "4.0", SignedRecord: recordText, SignedRecordSignature: signature}
	resolver := &testResolver{account: "synthetic-account", capability: capability, preparation: prep}
	caller, err := NewCaller(identity, store, resolver)
	if err != nil {
		t.Fatal(err)
	}
	input := client.EncryptedSubmissionInput{SubmissionID: submission, CallerKeyID: identity.CallerKeyID, Content: "immutable", MaxOutputTokens: 2048, Requirements: client.JobRequirements{Operation: "chat", Capabilities: []string{"textInput", "textOutput"}}}
	first, err := caller.EncryptSubmission(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	second, err := caller.EncryptSubmission(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	if first.Envelope != second.Envelope || resolver.resolveCalls != 1 || resolver.prepareCalls != 1 {
		t.Fatal("submission was not replayed immutably")
	}
	raw := store.values[submissionKey(submission)]
	var state storedSubmission
	if err = json.Unmarshal([]byte(raw), &state); err != nil {
		t.Fatal(err)
	}
	if len(state.Records) != 2 || state.PromptHead == "" {
		t.Fatal("incomplete protected submission")
	}
	input.Content = "different"
	if _, err = caller.EncryptSubmission(context.Background(), input); err == nil {
		t.Fatal("changed intent accepted")
	}
}

func TestContinuationRequiresValidFrozenState(t *testing.T) {
	identity, _ := GenerateIdentity("continuation", "continuation")
	store := &memoryStore{map[string]string{}}
	conversation := "12345678-1234-1234-1234-000000000002"
	state := storedConversation{Version: SchemaVersion, ConversationID: conversation, SettledHead: "head", NextSequence: 3, CallerContentPrivate: "private", CallerContentPublic: "public", BridgeID: "bridge-a", SignedRecord: "record", SignedRecordSignature: "signature"}
	data, _ := json.Marshal(state)
	store.values[conversationKey(conversation)] = string(data)
	resolver := &testResolver{account: "synthetic-account"}
	caller, _ := NewCaller(identity, store, resolver)
	_, err := caller.EncryptSubmission(context.Background(), client.EncryptedSubmissionInput{SubmissionID: "12345678-1234-4234-8234-123456789abc", ConversationHandle: conversation, CallerKeyID: identity.CallerKeyID, Content: "x", MaxOutputTokens: 2048})
	if err == nil {
		t.Fatal("malformed continuation content key accepted")
	}
}

func fixtureIdentity(f fixture) PrivateIdentity {
	caller := f.Recipients[0].Record
	return PrivateIdentity{
		CallerKeyID: f.Scope["caller_id"], AuthenticationPrivate: f.Identities["caller"]["authentication"],
		AuthenticationPublic: str(caller["authentication_public"]), Name: "fixture", Description: "synthetic fixture",
		SigningPublic: str(caller["signing_public"]), SigningPrivate: f.Identities["caller"]["signing"],
		SigningKeyID: str(caller["signing_key_id"]), CallerKind: "sdk",
	}
}

func newFixtureCaller(f fixture, store client.ProtectedStore, resolver Resolver) *Caller {
	gate := make(chan struct{}, 1)
	gate <- struct{}{}
	return &Caller{identity: fixtureIdentity(f), store: store, resolver: resolver, gate: gate}
}

func registerResult(t *testing.T, store *memoryStore, f fixture, message ProtectedMessage) client.EncryptedResult {
	t.Helper()
	turnID := str(f.Messages[1].Context["turn_id"])
	if m, err := decodeJSON(mustDecode(t, message.ProtectedContext)); err == nil {
		turnID = str(m.(map[string]any)["turn_id"])
	}
	bridge := f.Recipients[1]
	prompt := protected(f, 0)
	preparation := client.JobPreparation{
		SchemaVersion: SchemaVersion, DeploymentID: f.Scope["deployment_id"], AccountID: f.Scope["account_id"],
		ConversationID: f.Scope["conversation_id"], PreparationID: turnID, PromptMessageID: prompt.MessageID,
		CompletionMessageID: message.MessageID, PromptSequence: message.Sequence - 1, CompletionSequence: message.Sequence,
		ExpectedPriorHead: str(f.Messages[0].Context["prior_head"]), BridgeID: "bridge-a",
		SignedRecord: string(testMustCanonical(t, bridge.Record)), SignedRecordSignature: bridge.Signature,
	}
	data, err := json.Marshal(storedSubmission{Version: SchemaVersion, ContentPrivate: f.Identities["caller"]["content"], ContentPublic: str(f.Recipients[0].Record["content_public"]), Preparation: &preparation, Records: f.Recipients, PromptHead: messageContext(t, message)["prior_head"].(string)})
	if err != nil {
		t.Fatal(err)
	}
	store.values[submissionKey(turnID)] = string(data)
	store.values[jobKey(message.MessageID)] = turnID
	ciphertext := Encode(mustJSON(t, message))
	sum := sha256.Sum256([]byte(ciphertext))
	return client.EncryptedResult{JobID: message.MessageID, ResultID: message.MessageID, Envelope: client.EncryptedEnvelope{Version: SchemaVersion, Ciphertext: ciphertext, CiphertextSHA256: hex.EncodeToString(sum[:])}}
}

func laterFixtureCompletion(t *testing.T, f fixture) ProtectedMessage {
	t.Helper()
	context := map[string]any{}
	for key, value := range f.Messages[1].Context {
		context[key] = value
	}
	context["sequence"] = 4
	context["turn_id"] = "33333333-3333-4333-8333-333333333333"
	context["message_id"] = "44444444-4444-4444-8444-444444444444"
	context["prior_head"], _ = HashJSON(map[string]any{"domain": "synthetic-second-prompt-head"})
	dek := make([]byte, 32)
	nonce := make([]byte, 12)
	if _, err := rand.Read(dek); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	contextBytes := testMustCanonical(t, context)
	body, err := aesGCMEncrypt(dek, nonce, []byte("synthetic later completion"), contextBytes)
	if err != nil {
		t.Fatal(err)
	}
	records := f.Recipients
	rows := make([]ProtectedRecipient, 0, len(records))
	hashes := map[string]any{}
	for ordinal, recipient := range records {
		id, err := recipientID(recipient)
		if err != nil {
			t.Fatal(err)
		}
		aad := testMustCanonical(t, map[string]any{"domain": "kliques-conversation-slice-wrap-v1", "message_context": context, "recipient_id": recipient.Record["identity_id"], "recipient_kind": recipient.Record["kind"], "content_key_id": recipient.Record["content_key_id"]})
		public := mustDecode(t, recipient.Record["content_public"].(string))
		senderPrivate := mustDecode(t, f.Identities["bridge-a"]["authentication"])
		enc, ciphertext, err := HPKESeal(public, senderPrivate, dek, aad)
		if err != nil {
			t.Fatal(err)
		}
		wrap := Encode(enc) + "." + Encode(ciphertext)
		wrapHash, _ := HashJSON(wrap)
		rows = append(rows, ProtectedRecipient{str(recipient.Record["kind"]), str(recipient.Record["identity_id"]), str(recipient.Record["content_key_id"]), wrap, wrapHash, ordinal})
		hashes[id] = wrapHash
	}
	commitment := testMustCanonical(t, map[string]any{"domain": "kliques-conversation-slice-envelope-v1", "context": context, "nonce": Encode(nonce), "body_hash": HashBytes(body), "wrap_hashes": hashes})
	signing := mustDecode(t, f.Identities["bridge-a"]["signing"])
	return ProtectedMessage{MessageID: str(context["message_id"]), Sequence: 4, Role: "assistant", SenderKind: "bridge", SenderID: "bridge-a", SenderKeyID: str(records[1].Record["signing_key_id"]), ProtectedContext: Encode(contextBytes), Nonce: Encode(nonce), Body: Encode(body), BodyHash: HashBytes(body), SenderCommitment: Encode(commitment), SenderSignature: Encode(signEd25519(signing, commitment)), Recipients: rows}
}

func messageContext(t *testing.T, message ProtectedMessage) map[string]any {
	t.Helper()
	raw, err := decodeJSON(mustDecode(t, message.ProtectedContext))
	if err != nil {
		t.Fatal(err)
	}
	return raw.(map[string]any)
}
func mustDecode(t *testing.T, value string) []byte {
	t.Helper()
	raw, err := Decode(value, -1)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
func testMustCanonical(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := CanonicalJSON(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
func mustJSON(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestPersistedHistoricalDuplicateAndConcurrentRecovery(t *testing.T) {
	f := loadFixture(t)
	first := protected(f, 1)
	later := laterFixtureCompletion(t, f)
	store := &memoryStore{values: map[string]string{}}
	firstResult := registerResult(t, store, f, first)
	laterResult := registerResult(t, store, f, later)
	resolver := &testResolver{account: f.Scope["account_id"]}
	caller := newFixtureCaller(f, store, resolver)
	if got, err := caller.DecryptResult(context.Background(), firstResult); err != nil || got != "synthetic interop completion" {
		t.Fatalf("%q %v", got, err)
	}
	initial := store.values[conversationKey(f.Scope["conversation_id"])]
	if _, err := caller.DecryptResult(context.Background(), firstResult); err != nil {
		t.Fatal(err)
	}
	if store.values[conversationKey(f.Scope["conversation_id"])] != initial {
		t.Fatal("duplicate regressed state")
	}
	if got, err := caller.DecryptResult(context.Background(), laterResult); err != nil || got != "synthetic later completion" {
		t.Fatalf("%q %v", got, err)
	}
	newest := store.values[conversationKey(f.Scope["conversation_id"])]
	peer := newFixtureCaller(f, store, resolver)
	var wg sync.WaitGroup
	errs := make(chan error, 4)
	for _, result := range []client.EncryptedResult{laterResult, firstResult, laterResult, firstResult} {
		result := result
		wg.Add(1)
		go func() { defer wg.Done(); _, err := peer.DecryptResult(context.Background(), result); errs <- err }()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if store.values[conversationKey(f.Scope["conversation_id"])] != newest {
		t.Fatal("historical concurrent read regressed state")
	}
}

func TestConflictingSettledHeadDoesNotOverwriteHistory(t *testing.T) {
	f := loadFixture(t)
	resultMessage := protected(f, 1)
	store := &memoryStore{values: map[string]string{}}
	result := registerResult(t, store, f, resultMessage)
	caller := newFixtureCaller(f, store, &testResolver{account: f.Scope["account_id"]})
	if _, err := caller.DecryptResult(context.Background(), result); err != nil {
		t.Fatal(err)
	}
	key := conversationKey(f.Scope["conversation_id"])
	original := store.values[key]
	var state storedConversation
	if err := json.Unmarshal([]byte(original), &state); err != nil {
		t.Fatal(err)
	}
	state.SettledHead = "conflicting-head"
	changed, _ := json.Marshal(state)
	store.values[key] = string(changed)
	if _, err := caller.DecryptResult(context.Background(), result); err == nil {
		t.Fatal("conflicting head accepted")
	}
	if store.values[key] != string(changed) {
		t.Fatal("conflict overwrote protected history")
	}
}

func TestCallerMutexAcquisitionHonorsCancellation(t *testing.T) {
	identity, err := GenerateIdentity("cancel", "blocked acquisition")
	if err != nil {
		t.Fatal(err)
	}
	caller, err := NewCaller(identity, &memoryStore{values: map[string]string{}}, &testResolver{account: "account"})
	if err != nil {
		t.Fatal(err)
	}
	<-caller.gate
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	started := time.Now()
	go func() { done <- caller.ForgetJob(ctx, "blocked") }()
	time.Sleep(20 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if err != context.Canceled {
			t.Fatalf("%v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("canceled acquisition blocked")
	}
	if time.Since(started) > time.Second {
		t.Fatal("canceled acquisition blocked")
	}
	caller.release()
}
