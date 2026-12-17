package crypto

import (
	"crypto/ed25519"
	"encoding/json"
	"math"
	"os"
	"sort"
	"strings"
	"testing"

	"github.com/kliques/kliques-go/client"
)

type fixture struct {
	Scope        map[string]string            `json:"scope"`
	Identities   map[string]map[string]string `json:"identities"`
	Recipients   []RecipientRecord            `json:"recipients"`
	SnapshotHash string                       `json:"snapshot_hash"`
	Messages     []fixtureMessage             `json:"messages"`
	SettledHead  string                       `json:"settled_head"`
}
type fixtureMessage struct {
	Context                map[string]any `json:"context"`
	Nonce, Body, Signature string
	Wraps                  map[string]string `json:"wraps"`
}

func loadFixture(t *testing.T) fixture {
	t.Helper()
	data, err := os.ReadFile("../testdata/conversation_phase0_interop.json")
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.UseNumber()
	var f fixture
	if err = dec.Decode(&f); err != nil {
		t.Fatal(err)
	}
	return f
}
func fixtureScope(f fixture) Scope {
	return Scope{f.Scope["deployment_id"], f.Scope["account_id"], f.Scope["caller_id"], f.Scope["conversation_id"]}
}
func protected(f fixture, index int) ProtectedMessage {
	m := f.Messages[index]
	context, err := CanonicalJSON(m.Context)
	if err != nil {
		panic(err)
	}
	body, err := Decode(m.Body, -1)
	if err != nil {
		panic(err)
	}
	keys := make([]string, 0, len(m.Wraps))
	for k := range m.Wraps {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	rows := make([]ProtectedRecipient, 0, len(keys))
	hashes := map[string]any{}
	for i, k := range keys {
		parts := strings.Split(k, ":")
		wrapHash, _ := HashJSON(m.Wraps[k])
		rows = append(rows, ProtectedRecipient{parts[0], parts[1], parts[2], m.Wraps[k], wrapHash, i})
		hashes[k] = wrapHash
	}
	commitment, err := CanonicalJSON(map[string]any{"domain": "kliques-conversation-slice-envelope-v1", "context": m.Context, "nonce": m.Nonce, "body_hash": HashBytes(body), "wrap_hashes": hashes})
	if err != nil {
		panic(err)
	}
	return ProtectedMessage{str(m.Context["message_id"]), int64Number(m.Context["sequence"]), str(m.Context["role"]), str(m.Context["sender_kind"]), str(m.Context["sender_id"]), str(m.Context["sender_key_id"]), Encode(context), m.Nonce, m.Body, HashBytes(body), Encode(commitment), m.Signature, rows}
}
func str(v any) string      { s, _ := v.(string); return s }
func int64Number(v any) int { n, _ := number(v); return int(n) }

func TestIndependentFixtureSnapshotAndOpen(t *testing.T) {
	f := loadFixture(t)
	got, err := SnapshotHash(f.Recipients)
	if err != nil {
		t.Fatal(err)
	}
	if got != f.SnapshotHash {
		t.Fatalf("snapshot %s != %s", got, f.SnapshotHash)
	}
	prompt := protected(f, 0)
	completion := protected(f, 1)
	prior := str(f.Messages[0].Context["prior_head"])
	head, err := MessageHead(prior, prompt)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := OpenMessage(completion, f.Recipients, fixtureScope(f), f.Identities["caller"]["content"], ExpectedResult{str(completion.MessageID), "12345678-1234-1234-1234-000000000010", 2, head})
	if err != nil {
		t.Fatal(err)
	}
	if plain != "synthetic interop completion" {
		t.Fatal(plain)
	}
}
func TestFixtureRejectsTampering(t *testing.T) {
	f := loadFixture(t)
	prompt := protected(f, 0)
	completion := protected(f, 1)
	completion.Body = Encode(make([]byte, 40))
	head, _ := MessageHead(str(f.Messages[0].Context["prior_head"]), prompt)
	_, err := OpenMessage(completion, f.Recipients, fixtureScope(f), f.Identities["caller"]["content"], ExpectedResult{completion.MessageID, "12345678-1234-1234-1234-000000000010", 2, head})
	if err == nil {
		t.Fatal("tampered body accepted")
	}
}
func TestOpenRejectsWrapRowsNotExactlyAdmitted(t *testing.T) {
	f := loadFixture(t)
	prompt := protected(f, 0)
	completion := protected(f, 1)
	head, _ := MessageHead(str(f.Messages[0].Context["prior_head"]), prompt)
	expected := ExpectedResult{completion.MessageID, "12345678-1234-1234-1234-000000000010", 2, head}
	for _, mutate := range []func([]ProtectedRecipient) []ProtectedRecipient{
		func(rows []ProtectedRecipient) []ProtectedRecipient {
			rows[0].ContentKeyID = "substituted-key"
			return rows
		},
		func(rows []ProtectedRecipient) []ProtectedRecipient {
			rows[1] = rows[0]
			rows[1].Ordinal = 1
			return rows
		},
		func(rows []ProtectedRecipient) []ProtectedRecipient { return append(rows, rows[0]) },
	} {
		changed := completion
		changed.Recipients = append([]ProtectedRecipient(nil), completion.Recipients...)
		changed.Recipients = mutate(changed.Recipients)
		if _, err := OpenMessage(changed, f.Recipients, fixtureScope(f), f.Identities["caller"]["content"], expected); err == nil {
			t.Fatal("mismatched admitted recipient wrap accepted")
		}
	}
}

func TestSealHasValidEd25519Commitment(t *testing.T) {
	f := loadFixture(t)
	context := f.Messages[0].Context
	prep := client.JobPreparation{SchemaVersion: "4.0", DeploymentID: str(context["deployment_id"]), AccountID: str(context["account_id"]), ConversationID: str(context["conversation_id"]), PreparationID: str(context["turn_id"]), PromptMessageID: str(context["message_id"]), CompletionMessageID: "12345678-1234-1234-1234-000000000012", PromptSequence: 1, CompletionSequence: 2, ExpectedPriorHead: str(context["prior_head"]), BridgeID: "bridge-a"}
	message, err := SealMessage(fixtureScope(f), prep, f.Recipients, f.Identities["caller"]["authentication"], f.Identities["caller"]["signing"], "Go-generated schema-4 interop")
	if err != nil {
		t.Fatal(err)
	}
	commitment, _ := Decode(message.SenderCommitment, -1)
	signature, _ := Decode(message.SenderSignature, 64)
	public, _ := Decode(str(f.Recipients[0].Record["signing_public"]), 32)
	if !ed25519.Verify(public, commitment, signature) {
		t.Fatal("invalid sender commitment signature")
	}
}
func TestGeneratedIdentityProof(t *testing.T) {
	identity, err := GenerateIdentity("test", "SDK identity")
	if err != nil {
		t.Fatal(err)
	}
	proof, err := SignProof(identity, "bound enrollment message")
	if err != nil {
		t.Fatal(err)
	}
	sig, _ := Decode(proof, 64)
	pub, _ := Decode(identity.SigningPublic, 32)
	if !ed25519.Verify(pub, []byte("bound enrollment message"), sig) {
		t.Fatal("invalid proof")
	}
	id, _ := KeyID(identity.AuthenticationPublic)
	if id != identity.CallerKeyID {
		t.Fatal("caller key id mismatch")
	}
}

func TestOpenRejectsNoncanonicalAndTrailingJSON(t *testing.T) {
	f := loadFixture(t)
	prompt := protected(f, 0)
	completion := protected(f, 1)
	head, _ := MessageHead(str(f.Messages[0].Context["prior_head"]), prompt)
	expected := ExpectedResult{completion.MessageID, "12345678-1234-1234-1234-000000000010", 2, head}
	contextBytes, _ := Decode(completion.ProtectedContext, -1)
	for _, changedBytes := range [][]byte{
		append(append([]byte(nil), contextBytes...), []byte(" {}")...),
		[]byte(strings.Replace(string(contextBytes), `,"sequence":2`, `,"sequence":2,"sequence":2`, 1)),
	} {
		changed := completion
		changed.ProtectedContext = Encode(changedBytes)
		if _, err := OpenMessage(changed, f.Recipients, fixtureScope(f), f.Identities["caller"]["content"], expected); err == nil {
			t.Fatal("noncanonical protected_context accepted")
		}
	}
	commitment, _ := Decode(completion.SenderCommitment, -1)
	completion.SenderCommitment = Encode(append(append([]byte(nil), commitment...), []byte(" ")...))
	if _, err := OpenMessage(completion, f.Recipients, fixtureScope(f), f.Identities["caller"]["content"], expected); err == nil {
		t.Fatal("noncanonical commitment accepted")
	}
}

func TestNewCallerRejectsInvalidPrivateIdentityRelations(t *testing.T) {
	valid, err := GenerateIdentity("identity", "validation")
	if err != nil {
		t.Fatal(err)
	}
	store := &memoryStore{values: map[string]string{}}
	resolver := &testResolver{account: "account"}
	mutations := []func(*PrivateIdentity){
		func(i *PrivateIdentity) { i.AuthenticationPublic += "=" },
		func(i *PrivateIdentity) { i.CallerKeyID = "wrong" },
		func(i *PrivateIdentity) {
			other, _ := GenerateIdentity("other", "other")
			i.AuthenticationPublic = other.AuthenticationPublic
		},
		func(i *PrivateIdentity) {
			other, _ := GenerateIdentity("other", "other")
			i.SigningPublic = other.SigningPublic
		},
		func(i *PrivateIdentity) { i.SigningKeyID = "wrong" },
	}
	for index, mutate := range mutations {
		changed := valid
		mutate(&changed)
		if _, err := NewCaller(changed, store, resolver); err == nil {
			t.Fatalf("mutation %d accepted", index)
		}
	}
	if _, err := NewCaller(valid, store, resolver); err != nil {
		t.Fatal(err)
	}
}

func TestMessageHeadRejectsNoncanonicalCommitment(t *testing.T) {
	f := loadFixture(t)
	message := protected(f, 0)
	raw, _ := Decode(message.SenderCommitment, -1)
	message.SenderCommitment = Encode(append(raw, ' '))
	if _, err := MessageHead(str(f.Messages[0].Context["prior_head"]), message); err == nil {
		t.Fatal("MessageHead accepted a noncanonical commitment")
	}
}

func TestCanonicalJSONJavaScriptParity(t *testing.T) {
	value := map[string]any{"": 2, "😀": 1, "text": "<>&\u2028\u2029\b\n"}
	got, err := CanonicalJSON(value)
	if err != nil {
		t.Fatal(err)
	}
	want := "{\"text\":\"<>&\u2028\u2029\\b\\n\",\"😀\":1,\"\":2}"
	if string(got) != want {
		t.Fatalf("canonical parity mismatch\n got: %q\nwant: %q", string(got), want)
	}
}

func TestCanonicalJSONRequiresSafeCanonicalIntegers(t *testing.T) {
	for _, invalid := range []json.Number{"01", "+1", "-0", "1.0", "9007199254740992", "-9007199254740992"} {
		if _, err := CanonicalJSON(invalid); err == nil {
			t.Fatalf("accepted %q", invalid)
		}
	}
	for valid, want := range map[json.Number]string{"0": "0", "-1": "-1", "9007199254740991": "9007199254740991", "-9007199254740991": "-9007199254740991"} {
		got, err := CanonicalJSON(valid)
		if err != nil || string(got) != want {
			t.Fatalf("%q: %q %v", valid, got, err)
		}
	}
	if _, err := CanonicalJSON(math.Copysign(0, -1)); err == nil {
		t.Fatal("negative zero accepted")
	}
}
