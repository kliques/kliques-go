package crypto

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"

	"github.com/kliques/kliques-go/client"
)

type Resolver interface {
	AccountID() string
	Resolve(context.Context, client.EncryptedSubmissionInput) (client.Capability, error)
	Prepare(context.Context, client.JobPreparationRequest) (client.JobPreparation, error)
}
type ResolverClient struct {
	Client                       *client.Client
	Account, BridgeID, Operation string
}

func (r ResolverClient) AccountID() string { return r.Account }
func (r ResolverClient) Resolve(ctx context.Context, input client.EncryptedSubmissionInput) (client.Capability, error) {
	row, err := r.Client.Capabilities(ctx)
	if err != nil {
		return client.Capability{}, err
	}
	return SelectCapability(row.Capabilities, r.BridgeID, r.Operation)
}
func (r ResolverClient) Prepare(ctx context.Context, input client.JobPreparationRequest) (client.JobPreparation, error) {
	return r.Client.PrepareSubmission(ctx, input)
}
func SelectCapability(values []client.Capability, bridgeID, operation string) (client.Capability, error) {
	if operation == "" {
		operation = "chat"
	}
	eligible := []client.Capability{}
	for _, v := range values {
		if v.Operation == operation && v.JobProtocolVersion == SchemaVersion && v.SignedRecord != "" && v.SignedRecordSignature != "" && contains(v.InputModalities, "text") && contains(v.OutputModalities, "text") && v.BridgeID != "" && (bridgeID == "" || bridgeID == v.BridgeID) {
			eligible = append(eligible, v)
		}
	}
	if len(eligible) == 0 {
		return client.Capability{}, errors.New("no active text Bridge matches the requested capability")
	}
	if len(eligible) > 1 && bridgeID == "" {
		return client.Capability{}, errors.New("specify bridge ID because multiple text Bridges are active")
	}
	return eligible[0], nil
}

type Caller struct {
	identity PrivateIdentity
	store    client.ProtectedStore
	resolver Resolver
	gate     chan struct{}
}

func NewCaller(identity PrivateIdentity, store client.ProtectedStore, resolver Resolver) (*Caller, error) {
	if err := ValidatePrivateIdentity(identity); err != nil {
		return nil, fmt.Errorf("invalid caller identity: %w", err)
	}
	if identity.Name == "" || identity.Description == "" || store == nil || resolver == nil || resolver.AccountID() == "" {
		return nil, errors.New("complete identity, protected store and resolver are required")
	}
	gate := make(chan struct{}, 1)
	gate <- struct{}{}
	return &Caller{identity: identity, store: store, resolver: resolver, gate: gate}, nil
}
func (c *Caller) Identity() client.CallerIdentity { return c.identity.PublicIdentity() }
func (*Caller) GenerationPolicy() string          { return "bridge" }

type storedSubmission struct {
	Version        string                 `json:"version"`
	IntentHash     string                 `json:"intent_hash"`
	ContentPrivate string                 `json:"content_private"`
	ContentPublic  string                 `json:"content_public"`
	Preparation    *client.JobPreparation `json:"preparation,omitempty"`
	Records        []RecipientRecord      `json:"records,omitempty"`
	PromptHead     string                 `json:"prompt_head,omitempty"`
	Ciphertext     string                 `json:"ciphertext,omitempty"`
}
type storedConversation struct {
	Version               string `json:"version"`
	ConversationID        string `json:"conversation_id"`
	SettledHead           string `json:"settled_head"`
	NextSequence          int    `json:"next_sequence"`
	CallerContentPrivate  string `json:"caller_content_private"`
	CallerContentPublic   string `json:"caller_content_public"`
	BridgeID              string `json:"bridge_id"`
	SignedRecord          string `json:"signed_record"`
	SignedRecordSignature string `json:"signed_record_signature"`
}

func (c *Caller) EncryptSubmission(ctx context.Context, input client.EncryptedSubmissionInput) (client.EncryptedSubmissionOutput, error) {
	if err := c.acquire(ctx); err != nil {
		return client.EncryptedSubmissionOutput{}, err
	}
	defer c.release()
	if err := ctx.Err(); err != nil {
		return client.EncryptedSubmissionOutput{}, err
	}
	if input.CallerKeyID != c.identity.CallerKeyID {
		return client.EncryptedSubmissionOutput{}, errors.New("the submission Caller differs from the configured Caller")
	}
	if input.Instructions != nil || input.MaxOutputTokens != 2048 {
		return client.EncryptedSubmissionOutput{}, errors.New("schema-4 per-job generation overrides are not supported; configure the Bridge")
	}
	var prior *storedConversation
	if input.ConversationHandle != "" {
		v, found, err := c.store.Get(ctx, conversationKey(input.ConversationHandle))
		if err != nil {
			return client.EncryptedSubmissionOutput{}, err
		}
		if found {
			prior = &storedConversation{}
			if err = json.Unmarshal([]byte(v), prior); err != nil {
				return client.EncryptedSubmissionOutput{}, errors.New("the protected schema-4 conversation state is invalid")
			}
		}
		if err = validateConversation(prior, input.ConversationHandle); err != nil {
			return client.EncryptedSubmissionOutput{}, err
		}
	}
	subKey := submissionKey(input.SubmissionID)
	var state storedSubmission
	existing, found, err := c.store.Get(ctx, subKey)
	if err != nil {
		return client.EncryptedSubmissionOutput{}, err
	}
	if found {
		if err = json.Unmarshal([]byte(existing), &state); err != nil {
			return client.EncryptedSubmissionOutput{}, errors.New("the protected schema-4 submission state is invalid")
		}
	}
	intentHash, err := HashJSON(intent(input))
	if err != nil {
		return client.EncryptedSubmissionOutput{}, err
	}
	if found && (state.Version != SchemaVersion || state.IntentHash != intentHash) {
		return client.EncryptedSubmissionOutput{}, errors.New("this submission ID is bound to different schema-4 intent")
	}
	if found && state.Ciphertext != "" {
		return client.EncryptedSubmissionOutput{Envelope: envelope(state.Ciphertext)}, nil
	}
	if !found {
		state.Version = SchemaVersion
		state.IntentHash = intentHash
		if prior == nil {
			x, e := GenerateX25519()
			if e != nil {
				return client.EncryptedSubmissionOutput{}, e
			}
			state.ContentPrivate = Encode(x.Private)
			state.ContentPublic = Encode(x.Public)
		} else {
			state.ContentPrivate = prior.CallerContentPrivate
			state.ContentPublic = prior.CallerContentPublic
		}
		if err = c.write(ctx, subKey, state); err != nil {
			return client.EncryptedSubmissionOutput{}, err
		}
	}
	var bridge *client.Capability
	requirements := input.Requirements
	if prior == nil {
		b, e := c.resolver.Resolve(ctx, input)
		if e != nil {
			return client.EncryptedSubmissionOutput{}, e
		}
		bridge = &b
		if b.JobProtocolVersion != SchemaVersion || b.SignedRecord == "" || b.SignedRecordSignature == "" {
			return client.EncryptedSubmissionOutput{}, errors.New("the selected Bridge does not expose a signed schema-4 identity")
		}
		requirements.TargetBridgeID = b.BridgeID
	}
	prep := state.Preparation
	if prep == nil {
		p, e := c.resolver.Prepare(ctx, client.JobPreparationRequest{
			SubmissionID:       input.SubmissionID,
			ConversationHandle: input.ConversationHandle,
			CallerIdentity:     &client.JobPreparationCallerIdentity{CallerKeyID: c.identity.CallerKeyID, AuthenticationPublic: c.identity.AuthenticationPublic},
			ContentKeyID:       mustKeyID(state.ContentPublic),
			ContentPublicKey:   state.ContentPublic,
			Requirements:       requirements,
		})
		if e != nil {
			return client.EncryptedSubmissionOutput{}, e
		}
		prep = &p
	}
	if err = c.validatePreparation(input, prior, state, bridge, *prep); err != nil {
		return client.EncryptedSubmissionOutput{}, err
	}
	callerRecord := c.callerRecord(Scope{prep.DeploymentID, prep.AccountID, c.identity.CallerKeyID, prep.ConversationID}, state.ContentPublic)
	callerBytes, err := CanonicalJSON(callerRecord)
	if err != nil {
		return client.EncryptedSubmissionOutput{}, err
	}
	seed, err := Decode(c.identity.SigningPrivate, 32)
	if err != nil {
		return client.EncryptedSubmissionOutput{}, err
	}
	defer zeroBytes(seed)
	callerSigned := RecipientRecord{callerRecord, Encode(signEd25519(seed, callerBytes))}
	var bridgeRecord map[string]any
	if err = json.Unmarshal([]byte(prep.SignedRecord), &bridgeRecord); err != nil {
		return client.EncryptedSubmissionOutput{}, errors.New("schema-4 signed Bridge record is invalid")
	}
	records := []RecipientRecord{callerSigned, {bridgeRecord, prep.SignedRecordSignature}}
	scope := Scope{prep.DeploymentID, prep.AccountID, c.identity.CallerKeyID, prep.ConversationID}
	for i, r := range records {
		if err = VerifyRecipient(r, scope); err != nil {
			return client.EncryptedSubmissionOutput{}, fmt.Errorf("schema-4 recipient %d invalid: %w", i, err)
		}
	}
	if prep.BridgeID != bridgeRecord["identity_id"] || bridgeRecord["kind"] != "bridge" {
		return client.EncryptedSubmissionOutput{}, errors.New("the signed Bridge record differs from preparation")
	}
	if bridge != nil && (bridge.DecryptionPublic != bridgeRecord["content_public"] || bridge.DecryptionKeyID != bridgeRecord["content_key_id"] || bridge.AuthenticationPublic != bridgeRecord["authentication_public"] || bridge.AuthenticationKeyID != bridgeRecord["authentication_key_id"]) {
		return client.EncryptedSubmissionOutput{}, errors.New("the signed Bridge record differs from capability discovery")
	}
	message, err := SealMessage(scope, *prep, records, c.identity.AuthenticationPrivate, c.identity.SigningPrivate, input.Content)
	if err != nil {
		return client.EncryptedSubmissionOutput{}, err
	}
	snapshot, err := SnapshotHash(records)
	if err != nil {
		return client.EncryptedSubmissionOutput{}, err
	}
	admissionRows := make([]map[string]any, 0, len(records))
	for _, r := range records {
		admissionRows = append(admissionRows, admissionRecipient(r))
	}
	admission := map[string]any{"schema_version": SchemaVersion, "preparation_id": prep.PreparationID, "recipient_set_hash": snapshot, "recipients": admissionRows, "message": message}
	admissionBytes, err := json.Marshal(admission)
	if err != nil {
		return client.EncryptedSubmissionOutput{}, err
	}
	head, err := MessageHead(prep.ExpectedPriorHead, message)
	if err != nil {
		return client.EncryptedSubmissionOutput{}, err
	}
	state.Preparation = prep
	state.Records = records
	state.PromptHead = head
	state.Ciphertext = Encode(admissionBytes)
	if err = c.write(ctx, subKey, state); err != nil {
		return client.EncryptedSubmissionOutput{}, err
	}
	return client.EncryptedSubmissionOutput{Envelope: envelope(state.Ciphertext)}, nil
}
func (c *Caller) AcknowledgeSubmission(ctx context.Context, id string, job client.JobView) error {
	if err := c.acquire(ctx); err != nil {
		return err
	}
	defer c.release()
	if id != job.SubmissionID {
		return errors.New("the acknowledgement does not match the protected schema-4 submission")
	}
	_, found, err := c.store.Get(ctx, submissionKey(id))
	if err != nil {
		return err
	}
	if !found {
		return errors.New("the acknowledgement does not match the protected schema-4 submission")
	}
	return c.store.Set(ctx, jobKey(job.JobID), id)
}
func (c *Caller) DecryptResult(ctx context.Context, result client.EncryptedResult) (string, error) {
	if err := c.acquire(ctx); err != nil {
		return "", err
	}
	defer c.release()
	if result.Envelope.Version != SchemaVersion || len(result.Envelope.Ciphertext) > 12*1024*1024 {
		return "", errors.New("invalid schema-4 result envelope")
	}
	sum := sha256.Sum256([]byte(result.Envelope.Ciphertext))
	if hex.EncodeToString(sum[:]) != result.Envelope.CiphertextSHA256 {
		return "", errors.New("invalid schema-4 result envelope")
	}
	submissionID, found, err := c.store.Get(ctx, jobKey(result.JobID))
	if err != nil {
		return "", err
	}
	if !found {
		return "", errors.New("the original schema-4 response keys are unavailable")
	}
	raw, found, err := c.store.Get(ctx, submissionKey(submissionID))
	if err != nil {
		return "", err
	}
	var state storedSubmission
	if !found || json.Unmarshal([]byte(raw), &state) != nil || state.Preparation == nil || len(state.Records) == 0 {
		return "", errors.New("the protected schema-4 submission is incomplete")
	}
	ciphertext, err := Decode(result.Envelope.Ciphertext, -1)
	if err != nil {
		return "", err
	}
	var message ProtectedMessage
	if err = json.Unmarshal(ciphertext, &message); err != nil {
		return "", err
	}
	prep := state.Preparation
	output, err := OpenMessage(message, state.Records, Scope{prep.DeploymentID, prep.AccountID, c.identity.CallerKeyID, prep.ConversationID}, state.ContentPrivate, ExpectedResult{prep.CompletionMessageID, prep.PreparationID, prep.CompletionSequence, state.PromptHead})
	if err != nil {
		return "", err
	}
	settled, err := MessageHead(state.PromptHead, message)
	if err != nil {
		return "", err
	}
	conversation := storedConversation{SchemaVersion, prep.ConversationID, settled, prep.CompletionSequence + 1, state.ContentPrivate, state.ContentPublic, prep.BridgeID, prep.SignedRecord, prep.SignedRecordSignature}
	return output, c.settleConversation(ctx, conversation)
}
func (c *Caller) acquire(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case <-c.gate:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (c *Caller) release() { c.gate <- struct{}{} }

func (c *Caller) settleConversation(ctx context.Context, state storedConversation) error {
	key := conversationKey(state.ConversationID)
	serializedBytes, err := json.Marshal(state)
	if err != nil {
		return err
	}
	serialized := string(serializedBytes)
	persist := func() error {
		for attempt := 0; attempt < 32; attempt++ {
			saved, found, err := c.store.Get(ctx, key)
			if err != nil {
				return err
			}
			var expected *string
			if found {
				expected = &saved
				var current storedConversation
				if err := json.Unmarshal([]byte(saved), &current); err != nil ||
					current.Version != SchemaVersion || current.ConversationID != state.ConversationID ||
					current.NextSequence < 3 || current.SettledHead == "" ||
					current.CallerContentPrivate != state.CallerContentPrivate ||
					current.CallerContentPublic != state.CallerContentPublic ||
					current.BridgeID != state.BridgeID ||
					current.SignedRecord != state.SignedRecord ||
					current.SignedRecordSignature != state.SignedRecordSignature {
					return errors.New("the protected schema-4 conversation state is invalid or belongs to a different identity")
				}
				if current.NextSequence >= state.NextSequence {
					if current.NextSequence == state.NextSequence && current.SettledHead != state.SettledHead {
						return errors.New("conflicting schema-4 settled heads at the same sequence")
					}
					return nil
				}
			}
			if atomic, ok := c.store.(client.CompareAndSetStore); ok {
				changed, err := atomic.CompareAndSet(ctx, key, expected, serialized)
				if err != nil {
					return err
				}
				if changed {
					return nil
				}
				continue
			}
			return c.store.Set(ctx, key, serialized)
		}
		return errors.New("the schema-4 conversation state changed too often to settle safely; retry result retrieval")
	}
	if _, ok := c.store.(client.CompareAndSetStore); ok {
		return persist()
	}
	mutex := settlementMutex(c.store)
	mutex.Lock()
	defer mutex.Unlock()
	return persist()
}

var settlementMutexes sync.Map

func settlementMutex(store client.ProtectedStore) *sync.Mutex {
	key := fmt.Sprintf("%T:%p", store, store)
	value, _ := settlementMutexes.LoadOrStore(key, &sync.Mutex{})
	return value.(*sync.Mutex)
}

func (c *Caller) ForgetJob(ctx context.Context, job string) error {
	if err := c.acquire(ctx); err != nil {
		return err
	}
	defer c.release()
	id, found, err := c.store.Get(ctx, jobKey(job))
	if err != nil || !found {
		return err
	}
	if err = c.store.Delete(ctx, submissionKey(id)); err != nil {
		return err
	}
	return c.store.Delete(ctx, jobKey(job))
}

func (c *Caller) validatePreparation(input client.EncryptedSubmissionInput, prior *storedConversation, state storedSubmission, bridge *client.Capability, p client.JobPreparation) error {
	conversation := input.SubmissionID
	if input.ConversationHandle != "" {
		conversation = input.ConversationHandle
	}
	expectedHead := ""
	sequence := 1
	if prior != nil {
		expectedHead = prior.SettledHead
		sequence = prior.NextSequence
	} else {
		genesis, _ := HashJSON(map[string]any{"domain": "kliques-conversation-slice-genesis-v1", "deployment_id": p.DeploymentID, "account_id": p.AccountID, "caller_id": c.identity.CallerKeyID, "conversation_id": p.ConversationID})
		expectedHead = genesis
	}
	if p.SchemaVersion != SchemaVersion || p.AccountID != c.resolver.AccountID() || p.ConversationID != conversation || p.PreparationID != input.SubmissionID || p.PromptSequence != sequence || p.CompletionSequence != sequence+1 || p.ExpectedPriorHead != expectedHead || (bridge != nil && (bridge.BridgeID != p.BridgeID || bridge.SignedRecord != p.SignedRecord || bridge.SignedRecordSignature != p.SignedRecordSignature)) || (prior != nil && (prior.BridgeID != p.BridgeID || prior.SignedRecord != p.SignedRecord || prior.SignedRecordSignature != p.SignedRecordSignature)) {
		return errors.New("schema-4 preparation does not match this Caller, Bridge and submission")
	}
	return nil
}
func (c *Caller) callerRecord(scope Scope, contentPublic string) map[string]any {
	return map[string]any{"domain": "kliques-conversation-slice-recipient-v1", "deployment_id": scope.DeploymentID, "account_id": scope.AccountID, "caller_id": scope.CallerID, "conversation_id": scope.ConversationID, "identity_id": c.identity.CallerKeyID, "kind": "caller", "version": 1, "signing_public": c.identity.SigningPublic, "signing_key_id": c.identity.SigningKeyID, "authentication_public": c.identity.AuthenticationPublic, "authentication_key_id": c.identity.CallerKeyID, "content_public": contentPublic, "content_key_id": mustKeyID(contentPublic)}
}
func (c *Caller) write(ctx context.Context, key string, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return c.store.Set(ctx, key, string(data))
}
func validateConversation(v *storedConversation, handle string) error {
	if v == nil || v.Version != SchemaVersion || v.ConversationID != handle || v.NextSequence < 3 || v.CallerContentPrivate == "" || v.CallerContentPublic == "" {
		return errors.New("the protected schema-4 conversation state is invalid")
	}
	return nil
}
func intent(v client.EncryptedSubmissionInput) map[string]any {
	x := map[string]any{"submission_id": v.SubmissionID, "content": v.Content, "max_output_tokens": v.MaxOutputTokens, "caller_key_id": v.CallerKeyID, "requirements": v.Requirements}
	if v.ConversationHandle != "" {
		x["conversation_handle"] = v.ConversationHandle
	}
	if v.Instructions != nil {
		x["instructions"] = *v.Instructions
	}
	return x
}
func envelope(ciphertext string) client.EncryptedEnvelope {
	sum := sha256.Sum256([]byte(ciphertext))
	return client.EncryptedEnvelope{Version: SchemaVersion, Ciphertext: ciphertext, CiphertextSHA256: hex.EncodeToString(sum[:])}
}
func admissionRecipient(r RecipientRecord) map[string]any {
	return map[string]any{"recipient_kind": r.Record["kind"], "recipient_id": r.Record["identity_id"], "content_key_id": r.Record["content_key_id"], "content_public_key": r.Record["content_public"], "authentication_key_id": r.Record["authentication_key_id"], "authentication_public_key": r.Record["authentication_public"], "signing_key_id": r.Record["signing_key_id"], "signing_public_key": r.Record["signing_public"], "signed_record": mustCanonical(r.Record), "signature": r.Signature}
}
func mustCanonical(v any) string { b, _ := CanonicalJSON(v); return string(b) }
func mustKeyID(v string) string  { id, _ := KeyID(v); return id }
func signEd25519(seed, message []byte) []byte {
	return ed25519.Sign(ed25519.NewKeyFromSeed(seed), message)
}
func submissionKey(id string) string   { return "schema4.submission." + id }
func jobKey(id string) string          { return "schema4.job." + id }
func conversationKey(id string) string { return "schema4.conversation." + id }
func contains(values []string, want string) bool {
	for _, v := range values {
		if v == want {
			return true
		}
	}
	return false
}
