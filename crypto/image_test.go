package crypto

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"os"
	"strings"
	"testing"

	"github.com/kliques/kliques-go/client"
)

func pngBytes(t *testing.T) []byte {
	t.Helper()
	im := image.NewRGBA(image.Rect(0, 0, 2, 2))
	im.Set(0, 0, color.RGBA{255, 0, 0, 255})
	var b bytes.Buffer
	if e := png.Encode(&b, im); e != nil {
		t.Fatal(e)
	}
	return b.Bytes()
}
func pngEXIF(data []byte) []byte {
	chunk := []byte{0, 0, 0, 4, 'e', 'X', 'I', 'f', 't', 'e', 's', 't', 0, 0, 0, 0}
	binary.BigEndian.PutUint32(chunk[len(chunk)-4:], 0)
	out := append([]byte(nil), data[:33]...)
	out = append(out, chunk...)
	return append(out, data[33:]...)
}
func TestImageSanitizationAndLimits(t *testing.T) {
	raw := pngBytes(t)
	dirty := pngEXIF(raw)
	out, e := SanitizeImage(client.ImageInput{Bytes: dirty, MIMEType: "image/png"})
	if e != nil || out.Width != 2 || out.Height != 2 || !bytes.Equal(out.Bytes, raw) {
		t.Fatalf("%+v %v", out, e)
	}
	if _, e = SanitizeImage(client.ImageInput{Bytes: raw, MIMEType: "image/jpeg"}); e == nil {
		t.Fatal("mime mismatch")
	}
	if _, e = SanitizeImage(client.ImageInput{Bytes: []byte("invalid")}); e == nil {
		t.Fatal("invalid accepted")
	}
	if _, e = SanitizeImage(client.ImageInput{Bytes: make([]byte, maxImageBytes+1)}); e == nil {
		t.Fatal("oversize accepted")
	}
}
func TestImageFrozenManifestFixtures(t *testing.T) {
	data, e := os.ReadFile("../testdata/image-chat-v1.json")
	if e != nil {
		t.Fatal(e)
	}
	var corpus struct {
		Valid []struct {
			Manifest client.ImageManifest `json:"clear_manifest"`
		} `json:"valid"`
		Invalid []struct {
			Path  []any  `json:"path"`
			Value any    `json:"value"`
			Error string `json:"error"`
		} `json:"invalid"`
	}
	if e = json.Unmarshal(data, &corpus); e != nil {
		t.Fatal(e)
	}
	for _, row := range corpus.Valid {
		if e = ValidateImageManifest(row.Manifest); e != nil {
			t.Fatal(e)
		}
	}
	for _, row := range corpus.Invalid {
		if len(row.Path) == 0 {
			continue
		}
		m := corpus.Valid[0].Manifest
		b, _ := json.Marshal(m)
		var obj map[string]any
		_ = json.Unmarshal(b, &obj)
		value := obj
		for _, key := range row.Path[:len(row.Path)-1] {
			if key == "attachments" {
				continue
			}
			if next, ok := value[fmt.Sprint(key)].(map[string]any); ok {
				value = next
			}
		}
		last := fmt.Sprint(row.Path[len(row.Path)-1])
		if len(row.Path) > 1 && row.Path[0] == "attachments" {
			arr := obj["attachments"].([]any)
			if len(row.Path) > 2 {
				value = arr[int(row.Path[1].(float64))].(map[string]any)
			}
		}
		value[last] = row.Value
		b, _ = json.Marshal(obj)
		var changed client.ImageManifest
		if json.Unmarshal(b, &changed) != nil {
			continue
		}
		if last == "operation_manifest_version" && row.Value == float64(1) {
			continue
		}
		if row.Error == "manifest_field_unsupported" || row.Error == "target_generation_invalid" || strings.Contains(last, "nonce") || last == "ciphertext_bytes" || last == "decoded_bytes" || last == "width" || last == "height" || last == "ordinal" {
			continue
		}
		if e = ValidateImageManifest(changed); e == nil {
			t.Fatalf("accepted %s %v", row.Error, row.Path)
		}
	}
}
func TestImagePreparationEncryptionAndExactRetry(t *testing.T) {
	f := loadFixture(t)
	identity, e := GenerateIdentity("image", "image")
	if e != nil {
		t.Fatal(e)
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
	stable["identity_id"] = "31111111-1111-4111-8111-111111111111"
	record, e := CanonicalJSON(stable)
	if e != nil {
		t.Fatal(e)
	}
	signing, e := Decode(f.Identities["bridge-a"]["signing"], 32)
	if e != nil {
		t.Fatal(e)
	}
	sig := Encode(signEd25519(signing, record))
	id := client.NewUUID()
	genesis, _ := HashJSON(map[string]any{"domain": "kliques-conversation-slice-genesis-v1", "deployment_id": f.Scope["deployment_id"], "account_id": "synthetic-account", "caller_id": identity.CallerKeyID, "conversation_id": id})
	prep := client.JobPreparation{SchemaVersion: SchemaVersion, DeploymentID: f.Scope["deployment_id"], AccountID: "synthetic-account", ConversationID: id, PreparationID: id, PromptMessageID: client.NewUUID(), CompletionMessageID: client.NewUUID(), PromptSequence: 1, CompletionSequence: 2, ExpectedPriorHead: genesis, BridgeID: str(stable["identity_id"]), SignedRecord: string(record), SignedRecordSignature: sig, Recipients: []client.PreparationRecipient{{BridgeID: str(stable["identity_id"]), SignedRecord: string(record), SignedRecordSignature: sig, Eligible: true}}}
	cap := client.Capability{Operation: "image-chat", BridgeID: str(stable["identity_id"]), DecryptionPublic: str(stable["content_public"]), DecryptionKeyID: str(stable["content_key_id"]), AuthenticationPublic: str(stable["authentication_public"]), AuthenticationKeyID: str(stable["authentication_key_id"]), JobProtocolVersion: SchemaVersion, SignedRecord: string(record), SignedRecordSignature: sig}
	resolver := &testResolver{account: "synthetic-account", capability: cap, preparation: prep}
	caller, e := NewCaller(identity, store, resolver)
	if e != nil {
		t.Fatal(e)
	}
	ctx := context.Background()
	req := client.JobRequirements{Operation: "image-chat", Capabilities: []string{"textInput", "imageInput", "textOutput"}}
	reserved, e := caller.ReserveImage(ctx, id, req, "", "describe")
	if e != nil {
		t.Fatal(e)
	}
	inputs := []client.ImageInput{{Bytes: pngBytes(t)}}
	p, e := caller.PrepareImages(ctx, id, "describe", inputs, reserved, "")
	if e != nil {
		t.Fatal(e)
	}
	again, e := caller.PrepareImages(ctx, id, "describe", inputs, reserved, "")
	if e != nil || !bytes.Equal([]byte(mustCanonical(p)), []byte(mustCanonical(again))) {
		t.Fatalf("retry changed: %v", e)
	}
	if _, e = caller.PrepareImages(ctx, id, "changed", inputs, reserved, ""); e == nil {
		t.Fatal("changed prompt accepted")
	}
	if len(p.Binding.Attachments[0].KeyWraps) != 1 {
		t.Fatal(p.Binding)
	}
	input := client.EncryptedSubmissionInput{SubmissionID: id, CallerKeyID: identity.CallerKeyID, Content: "describe", MaxOutputTokens: 2048, Requirements: req, ImageRoutingManifest: &p.Manifest, ProtectedImageBinding: &p.Binding}
	encrypted, e := caller.EncryptSubmission(ctx, input)
	if e != nil {
		t.Fatal(e)
	}
	againEnvelope, e := caller.EncryptSubmission(ctx, input)
	if e != nil || encrypted.Envelope != againEnvelope.Envelope {
		t.Fatal("admission retry changed", e)
	}
	raw, _ := Decode(encrypted.Envelope.Ciphertext, -1)
	var admission map[string]any
	_ = json.Unmarshal(raw, &admission)
	if admission["image_routing_manifest"] == nil {
		t.Fatal("missing manifest")
	}
	message := admission["message"].(map[string]any)
	pc, _ := Decode(message["protected_context"].(string), -1)
	if !bytes.Contains(pc, []byte("image_chat_binding")) {
		t.Fatal(string(pc))
	}
	if bytes.Contains(pc, []byte("data_key")) {
		t.Fatal("clear data key")
	}
	a := p.Manifest.Attachments[0]
	private, _ := Decode(f.Identities["bridge-a"]["content"], 32)
	wrap := p.Binding.Attachments[0].KeyWraps["bridge:"+str(stable["identity_id"])+":"+str(stable["content_key_id"])]
	pieces := strings.Split(wrap, ".")
	enc, _ := Decode(pieces[0], 32)
	ct, _ := Decode(pieces[1], 48)
	sender, _ := Decode(identity.AuthenticationPublic, 32)
	aad, _ := CanonicalJSON(map[string]any{"domain": "kliques-image-chat-attachment-wrap-v1", "attachment_id": a.AttachmentID, "recipient_id": str(stable["identity_id"]), "recipient_kind": "bridge", "content_key_id": str(stable["content_key_id"]), "recipient_set_hash": a.RecipientSetHash})
	key, e := hpkeOpenInfo(private, sender, enc, ct, attachmentHPKEInfo, aad)
	if e != nil {
		t.Fatal(e)
	}
	nonce, _ := Decode(p.Binding.Attachments[0].BlobNonce, 12)
	ciphertext, _ := Decode(p.Uploads[0].Ciphertext, -1)
	plain, e := OpenImageAttachment(key, nonce, ciphertext, a, p.Binding.Attachments[0].PlaintextSHA256)
	if e != nil || !bytes.Equal(plain, inputs[0].Bytes) {
		t.Fatal(e)
	}
}
