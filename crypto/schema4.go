// Package crypto implements Kliques schema-4 signing, HPKE and conversation protection.
package crypto

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/kliques/kliques-go/client"
)

const SchemaVersion = "4.0"

type Scope struct{ DeploymentID, AccountID, CallerID, ConversationID string }

func (s Scope) Map() map[string]any {
	return map[string]any{"deployment_id": s.DeploymentID, "account_id": s.AccountID, "caller_id": s.CallerID, "conversation_id": s.ConversationID}
}

type RecipientRecord struct {
	Record    map[string]any `json:"record"`
	Signature string         `json:"signature"`
}
type ProtectedRecipient struct {
	RecipientKind string `json:"recipient_kind"`
	RecipientID   string `json:"recipient_id"`
	ContentKeyID  string `json:"content_key_id"`
	Wrap          string `json:"wrap"`
	WrapHash      string `json:"wrap_hash"`
	Ordinal       int    `json:"ordinal"`
}
type ProtectedMessage struct {
	MessageID        string               `json:"message_id"`
	Sequence         int                  `json:"sequence"`
	Role             string               `json:"role"`
	SenderKind       string               `json:"sender_kind"`
	SenderID         string               `json:"sender_id"`
	SenderKeyID      string               `json:"sender_key_id"`
	ProtectedContext string               `json:"protected_context"`
	Nonce            string               `json:"nonce"`
	Body             string               `json:"body"`
	BodyHash         string               `json:"body_hash"`
	SenderCommitment string               `json:"sender_commitment"`
	SenderSignature  string               `json:"sender_signature"`
	Recipients       []ProtectedRecipient `json:"recipients"`
}
type ExpectedResult struct {
	MessageID, TurnID string
	Sequence          int
	PriorHead         string
}

func KeyID(publicKey string) (string, error) {
	if _, err := Decode(publicKey, 32); err != nil {
		return "", err
	}
	return HashJSON(map[string]any{"crv": "X25519", "kty": "OKP", "x": publicKey})
}
func SnapshotHash(records []RecipientRecord) (string, error) {
	return HashJSON(map[string]any{"domain": "kliques-conversation-slice-snapshot-v1", "membership_version": 1, "recipients": records})
}
func recipientID(r RecipientRecord) (string, error) {
	kind, err := required(r.Record, "kind")
	if err != nil {
		return "", err
	}
	id, err := required(r.Record, "identity_id")
	if err != nil {
		return "", err
	}
	key, err := required(r.Record, "content_key_id")
	if err != nil {
		return "", err
	}
	return kind + ":" + id + ":" + key, nil
}
func MessageHead(prior string, message ProtectedMessage) (string, error) {
	commitmentBytes, err := Decode(message.SenderCommitment, -1)
	if err != nil {
		return "", err
	}
	commitment, err := decodeJSON(commitmentBytes)
	if err != nil {
		return "", err
	}
	canonicalCommitment, err := CanonicalJSON(commitment)
	if err != nil || !bytes.Equal(canonicalCommitment, commitmentBytes) {
		return "", errors.New("schema-4 sender commitment is not canonical JSON")
	}
	descriptor, err := HashJSON(map[string]any{"commitment": commitment, "signature": message.SenderSignature})
	if err != nil {
		return "", err
	}
	return HashJSON(map[string]any{"domain": "kliques-conversation-slice-head-v1", "prior_head": prior, "descriptor_hash": descriptor})
}
func VerifyRecipient(recipient RecipientRecord, scope Scope) error {
	r := recipient.Record
	stable := r["domain"] == "kliques-conversation-bridge-key-record-v1" && r["kind"] == "bridge" && len(r) == 10
	scoped := r["domain"] == "kliques-conversation-slice-recipient-v1" && len(r) == 14
	for key, value := range scope.Map() {
		if r[key] != value {
			scoped = false
		}
	}
	kind, err := required(r, "kind")
	if err != nil {
		return err
	}
	cp, err := required(r, "content_public")
	if err != nil {
		return err
	}
	ap, err := required(r, "authentication_public")
	if err != nil {
		return err
	}
	sp, err := required(r, "signing_public")
	if err != nil {
		return err
	}
	ck, err := KeyID(cp)
	if err != nil {
		return invalidRecipient(err)
	}
	ak, err := KeyID(ap)
	if err != nil {
		return invalidRecipient(err)
	}
	skh, err := HashJSON(map[string]any{"crv": "Ed25519", "kty": "OKP", "x": sp})
	if err != nil {
		return err
	}
	version, ok := number(r["version"])
	valid := (stable || scoped) && (kind == "caller" || kind == "bridge") && (kind != "caller" || r["identity_id"] == scope.CallerID) && ok && version >= 1 && cp != ap && r["content_key_id"] == ck && r["authentication_key_id"] == ak && r["signing_key_id"] == skh
	pub, err1 := Decode(sp, 32)
	sig, err2 := Decode(recipient.Signature, 64)
	data, err3 := CanonicalJSON(r)
	if !valid || err1 != nil || err2 != nil || err3 != nil || !ed25519.Verify(ed25519.PublicKey(pub), data, sig) {
		return errors.New("schema-4 recipient identity or signature is invalid")
	}
	return nil
}
func SealMessage(scope Scope, prep client.JobPreparation, records []RecipientRecord, authenticationPrivate, signingPrivate, plaintext string, images ...*client.ProtectedImageBinding) (ProtectedMessage, error) {
	var result ProtectedMessage
	if len(records) == 0 {
		return result, errors.New("at least one recipient is required")
	}
	clear := []byte(plaintext)
	if len(clear) == 0 || len(clear) > 256*1024 {
		return result, errors.New("the schema-4 text prompt must fit within 256 KiB")
	}
	auth, err := Decode(authenticationPrivate, 32)
	if err != nil {
		return result, err
	}
	defer zeroBytes(auth)
	sign, err := Decode(signingPrivate, 32)
	if err != nil {
		return result, err
	}
	defer zeroBytes(sign)
	recipientHash, err := SnapshotHash(records)
	if err != nil {
		return result, err
	}
	context := scope.Map()
	context["domain"] = "kliques-conversation-slice-body-v1"
	context["schema"] = SchemaVersion
	context["body_algorithm"] = "AES-256-GCM"
	context["turn_id"] = prep.PreparationID
	context["message_id"] = prep.PromptMessageID
	context["sequence"] = prep.PromptSequence
	context["role"] = "user"
	context["sender_id"] = scope.CallerID
	context["sender_kind"] = "caller"
	context["sender_key_id"] = records[0].Record["signing_key_id"]
	context["recipient_set_hash"] = recipientHash
	context["prior_head"] = prep.ExpectedPriorHead
	if len(images) > 0 && images[0] != nil {
		if err := validateImageBinding(*images[0]); err != nil {
			return result, err
		}
		context["image_chat_binding"] = images[0]
	}
	dek := make([]byte, 32)
	defer zeroBytes(dek)
	nonce := make([]byte, 12)
	if _, err = rand.Read(dek); err != nil {
		return result, err
	}
	if _, err = rand.Read(nonce); err != nil {
		return result, err
	}
	contextBytes, err := CanonicalJSON(context)
	if err != nil {
		return result, err
	}
	body, err := aesGCMEncrypt(dek, nonce, clear, contextBytes)
	if err != nil {
		return result, err
	}
	rows := make([]ProtectedRecipient, 0, len(records))
	hashes := map[string]any{}
	for i, record := range records {
		rid, err := recipientID(record)
		if err != nil {
			return result, err
		}
		aad, err := CanonicalJSON(map[string]any{"domain": "kliques-conversation-slice-wrap-v1", "message_context": context, "recipient_id": record.Record["identity_id"], "recipient_kind": record.Record["kind"], "content_key_id": record.Record["content_key_id"]})
		if err != nil {
			return result, err
		}
		public, err := Decode(fmt.Sprint(record.Record["content_public"]), 32)
		if err != nil {
			return result, err
		}
		enc, ct, err := HPKESeal(public, auth, dek, aad)
		if err != nil {
			return result, err
		}
		wrap := Encode(enc) + "." + Encode(ct)
		hash, err := HashJSON(wrap)
		if err != nil {
			return result, err
		}
		rows = append(rows, ProtectedRecipient{fmt.Sprint(record.Record["kind"]), fmt.Sprint(record.Record["identity_id"]), fmt.Sprint(record.Record["content_key_id"]), wrap, hash, i})
		hashes[rid] = hash
	}
	bodyHash := HashBytes(body)
	commitment, err := CanonicalJSON(map[string]any{"domain": "kliques-conversation-slice-envelope-v1", "context": context, "nonce": Encode(nonce), "body_hash": bodyHash, "wrap_hashes": hashes})
	if err != nil {
		return result, err
	}
	sig := ed25519.Sign(ed25519.NewKeyFromSeed(sign), commitment)
	return ProtectedMessage{prep.PromptMessageID, prep.PromptSequence, "user", "caller", scope.CallerID, fmt.Sprint(records[0].Record["signing_key_id"]), Encode(contextBytes), Encode(nonce), Encode(body), bodyHash, Encode(commitment), Encode(sig), rows}, nil
}
func OpenMessage(message ProtectedMessage, records []RecipientRecord, scope Scope, contentPrivate string, expected ExpectedResult) (string, error) {
	for _, record := range records {
		if err := VerifyRecipient(record, scope); err != nil {
			return "", err
		}
	}
	contextBytes, err := Decode(message.ProtectedContext, -1)
	if err != nil {
		return "", err
	}
	raw, err := decodeJSON(contextBytes)
	if err != nil {
		return "", err
	}
	context, ok := raw.(map[string]any)
	if !ok || (len(context) != 16 && (len(context) != 17 || context["image_chat_binding"] == nil)) {
		return "", errors.New("invalid schema-4 protected context")
	}
	canonicalContext, err := CanonicalJSON(context)
	if err != nil || !bytes.Equal(canonicalContext, contextBytes) {
		return "", errors.New("schema-4 protected context is not canonical JSON")
	}
	var sender *RecipientRecord
	for i := range records {
		if records[i].Record["kind"] == "bridge" && records[i].Record["identity_id"] == context["sender_id"] {
			sender = &records[i]
			break
		}
	}
	if sender == nil {
		return "", errors.New("schema-4 sender identity unavailable")
	}
	snapshot, err := SnapshotHash(records)
	if err != nil {
		return "", err
	}
	seq, seqOK := number(context["sequence"])
	outerSeq := int64(message.Sequence)
	if context["domain"] != "kliques-conversation-slice-body-v1" || context["schema"] != SchemaVersion || context["body_algorithm"] != "AES-256-GCM" || !scopeMatches(context, scope) || context["recipient_set_hash"] != snapshot || context["message_id"] != expected.MessageID || context["turn_id"] != expected.TurnID || !seqOK || seq != int64(expected.Sequence) || context["prior_head"] != expected.PriorHead || context["role"] != "assistant" || context["sender_kind"] != "bridge" || context["sender_key_id"] != sender.Record["signing_key_id"] || message.MessageID != fmt.Sprint(context["message_id"]) || outerSeq != seq || message.Role != fmt.Sprint(context["role"]) || message.SenderKind != fmt.Sprint(context["sender_kind"]) || message.SenderID != fmt.Sprint(context["sender_id"]) || message.SenderKeyID != fmt.Sprint(context["sender_key_id"]) {
		return "", errors.New("schema-4 protected message context is invalid")
	}
	body, err := Decode(message.Body, -1)
	if err != nil || message.BodyHash != HashBytes(body) {
		return "", errors.New("schema-4 body commitment is invalid")
	}
	nonce, err := Decode(message.Nonce, 12)
	if err != nil {
		return "", err
	}
	admitted := make(map[string]RecipientRecord, len(records))
	for _, record := range records {
		id, err := recipientID(record)
		if err != nil || admitted[id].Record != nil {
			return "", errors.New("schema-4 admitted recipient set is invalid")
		}
		admitted[id] = record
	}
	if len(message.Recipients) != len(admitted) {
		return "", errors.New("schema-4 recipient wrap count does not match admitted records")
	}
	hashes := map[string]any{}
	matched := make(map[string]bool, len(admitted))
	var selected *ProtectedRecipient
	for i := range message.Recipients {
		row := &message.Recipients[i]
		id := row.RecipientKind + ":" + row.RecipientID + ":" + row.ContentKeyID
		record, ok := admitted[id]
		if !ok || matched[id] || hashes[id] != nil || row.Ordinal != i ||
			row.RecipientKind != fmt.Sprint(record.Record["kind"]) ||
			row.RecipientID != fmt.Sprint(record.Record["identity_id"]) ||
			row.ContentKeyID != fmt.Sprint(record.Record["content_key_id"]) {
			return "", errors.New("schema-4 recipient wrap does not exactly match an admitted record")
		}
		h, err := HashJSON(row.Wrap)
		if err != nil || h != row.WrapHash {
			return "", errors.New("schema-4 recipient wrap commitment is invalid")
		}
		matched[id] = true
		hashes[id] = h
		if row.RecipientKind == "caller" && row.RecipientID == scope.CallerID {
			selected = row
		}
	}
	if len(matched) != len(admitted) || selected == nil {
		return "", errors.New("schema-4 admitted caller recipient wrap is unavailable")
	}
	commitment, err := CanonicalJSON(map[string]any{"domain": "kliques-conversation-slice-envelope-v1", "context": context, "nonce": message.Nonce, "body_hash": message.BodyHash, "wrap_hashes": hashes})
	if err != nil {
		return "", err
	}
	givenCommitment, err := Decode(message.SenderCommitment, -1)
	if err != nil || string(givenCommitment) != string(commitment) {
		return "", errors.New("schema-4 sender commitment is invalid")
	}
	parsedCommitment, err := decodeJSON(givenCommitment)
	if err != nil {
		return "", errors.New("schema-4 sender commitment JSON is invalid")
	}
	canonicalCommitment, err := CanonicalJSON(parsedCommitment)
	if err != nil || !bytes.Equal(canonicalCommitment, givenCommitment) {
		return "", errors.New("schema-4 sender commitment is not canonical JSON")
	}
	sig, err := Decode(message.SenderSignature, 64)
	if err != nil {
		return "", err
	}
	public, err := Decode(fmt.Sprint(sender.Record["signing_public"]), 32)
	if err != nil || !ed25519.Verify(ed25519.PublicKey(public), commitment, sig) {
		return "", errors.New("schema-4 sender signature is invalid")
	}
	pieces := strings.Split(selected.Wrap, ".")
	if len(pieces) != 2 {
		return "", errors.New("malformed schema-4 HPKE wrap")
	}
	enc, err := Decode(pieces[0], 32)
	if err != nil {
		return "", err
	}
	ct, err := Decode(pieces[1], -1)
	if err != nil {
		return "", err
	}
	private, err := Decode(contentPrivate, 32)
	if err != nil {
		return "", err
	}
	defer zeroBytes(private)
	senderAuth, err := Decode(fmt.Sprint(sender.Record["authentication_public"]), 32)
	if err != nil {
		return "", err
	}
	aad, err := CanonicalJSON(map[string]any{"domain": "kliques-conversation-slice-wrap-v1", "message_context": context, "recipient_id": scope.CallerID, "recipient_kind": "caller", "content_key_id": selected.ContentKeyID})
	if err != nil {
		return "", err
	}
	dek, err := HPKEOpen(private, senderAuth, enc, ct, aad)
	if err != nil {
		return "", errors.New("schema-4 HPKE opening failed")
	}
	defer zeroBytes(dek)
	clear, err := aesGCMDecrypt(dek, nonce, body, contextBytes)
	if err != nil {
		return "", errors.New("schema-4 body decryption failed")
	}
	return string(clear), nil
}
func aesGCMEncrypt(key, nonce, plaintext, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	g, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return g.Seal(nil, nonce, plaintext, aad), nil
}
func aesGCMDecrypt(key, nonce, ciphertext, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	g, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return g.Open(nil, nonce, ciphertext, aad)
}
func required(m map[string]any, key string) (string, error) {
	s, ok := m[key].(string)
	if !ok || s == "" {
		return "", fmt.Errorf("missing schema-4 field %s", key)
	}
	return s, nil
}
func number(v any) (int64, bool) {
	switch n := v.(type) {
	case json.Number:
		i, e := n.Int64()
		return i, e == nil
	case float64:
		return int64(n), n == float64(int64(n))
	case int:
		return int64(n), true
	case int64:
		return n, true
	}
	return 0, false
}
func scopeMatches(v map[string]any, s Scope) bool {
	for k, want := range s.Map() {
		if fmt.Sprint(v[k]) != fmt.Sprint(want) {
			return false
		}
	}
	return true
}
func invalidRecipient(err error) error {
	return fmt.Errorf("schema-4 recipient identity is invalid: %w", err)
}
func TextHash(value string) string {
	sum := sha256.Sum256([]byte(value))
	return fmt.Sprintf("%x", sum[:])
}
func parseJSONMap(data []byte) (map[string]any, error) {
	raw, err := decodeJSON(data)
	if err != nil {
		return nil, err
	}
	m, ok := raw.(map[string]any)
	if !ok {
		return nil, errors.New("JSON value is not an object")
	}
	return m, nil
}
func intField(m map[string]any, key string) (int, error) {
	n, ok := number(m[key])
	if !ok || n < 0 || n > int64(^uint(0)>>1) {
		return 0, errors.New("invalid " + key)
	}
	return int(n), nil
}
func zeroBytes(value []byte) {
	for i := range value {
		value[i] = 0
	}
}
func validJSONNumberString(v any) bool {
	n, ok := number(v)
	return ok && strconv.FormatInt(n, 10) == fmt.Sprint(v)
}
