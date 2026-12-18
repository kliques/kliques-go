package crypto

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/kliques/kliques-go/client"
)

type PreparedImages = client.PreparedImages

func (c *Caller) ImageRecipients(p client.JobPreparation, target string) ([]RecipientRecord, error) {
	if len(p.Recipients) == 0 {
		var r map[string]any
		if e := json.Unmarshal([]byte(p.SignedRecord), &r); e != nil {
			return nil, e
		}
		if target != "" && target != p.BridgeID {
			return nil, errors.New("no eligible frozen Bridge")
		}
		return []RecipientRecord{{r, p.SignedRecordSignature}}, nil
	}
	rows := []RecipientRecord{}
	for _, row := range p.Recipients {
		if target != "" && row.BridgeID != target {
			continue
		}
		var r map[string]any
		if e := json.Unmarshal([]byte(row.SignedRecord), &r); e != nil {
			return nil, e
		}
		if r["identity_id"] != row.BridgeID {
			return nil, errors.New("signed Bridge differs from preparation")
		}
		rows = append(rows, RecipientRecord{r, row.SignedRecordSignature})
	}
	return rows, nil
}
func (c *Caller) PrepareImages(ctx context.Context, preparationID, prompt string, inputs []client.ImageInput, p client.JobPreparation, target string) (PreparedImages, error) {
	var out PreparedImages
	if len(inputs) < 1 || len(inputs) > 4 {
		return out, errors.New("attachment_count_exceeded")
	}
	if p.PreparationID != preparationID {
		return out, errors.New("attachment_binding_invalid")
	}
	var state storedSubmission
	raw, found, e := c.store.Get(ctx, submissionKey(preparationID))
	if e != nil {
		return out, e
	}
	if !found || json.Unmarshal([]byte(raw), &state) != nil || state.Preparation == nil {
		return out, errors.New("protected preparation must be reserved first")
	}
	if state.Preparation.PreparationID != preparationID {
		return out, errors.New("attachment_binding_invalid")
	}
	recipients, e := c.ImageRecipients(p, target)
	if e != nil {
		return out, e
	}
	callerRec := c.callerRecord(Scope{p.DeploymentID, p.AccountID, c.identity.CallerKeyID, p.ConversationID}, state.ContentPublic)
	cb, e := CanonicalJSON(callerRec)
	if e != nil {
		return out, e
	}
	seed, e := Decode(c.identity.SigningPrivate, 32)
	if e != nil {
		return out, e
	}
	defer zeroBytes(seed)
	recipients = append([]RecipientRecord{{callerRec, Encode(signEd25519(seed, cb))}}, recipients...)
	hash, e := SnapshotHash(recipients)
	if e != nil {
		return out, e
	}
	values := []map[string]any{}
	for _, v := range inputs {
		values = append(values, map[string]any{"bytes": Encode(v.Bytes), "mimeType": valueOrNil(v.MIMEType)})
	}
	digest, e := HashJSON(values)
	if e != nil {
		return out, e
	}
	key := "schema4.image." + preparationID
	if raw, exists, e := c.store.Get(ctx, key); e != nil {
		return out, e
	} else if exists {
		if json.Unmarshal([]byte(raw), &out) != nil || out.Prompt != prompt || out.Input != digest {
			return out, errors.New("this preparation ID is bound to different image or prompt bytes")
		}
		for _, a := range out.Manifest.Attachments {
			if a.RecipientSetHash != hash {
				return out, errors.New("this preparation ID is bound to a different recipient set")
			}
		}
		return out, nil
	}
	out.Prompt = prompt
	out.Input = digest
	out.Manifest = ImageManifest([]client.ImageDescriptor{})
	out.Binding = client.ProtectedImageBinding{Manifest: out.Manifest, Attachments: []client.ProtectedAttachment{}}
	out.Uploads = []client.AttachmentUpload{}
	total := 0
	for ordinal, input := range inputs {
		image, e := SanitizeImage(input)
		if e != nil {
			return out, e
		}
		id := client.NewUUID()
		dataKey, e := imageRandom(32)
		if e != nil {
			return out, e
		}
		nonce, e := imageRandom(12)
		if e != nil {
			return out, e
		}
		plaintext := HashBytes(image.Bytes)
		a := client.ImageDescriptor{AttachmentID: id, Ordinal: ordinal, MIMEType: image.MIMEType, DecodedBytes: len(image.Bytes), Width: image.Width, Height: image.Height, RecipientSetHash: hash}
		aad, e := imageAAD(a, plaintext)
		if e != nil {
			return out, e
		}
		ciphertext, e := sealImage(dataKey, nonce, image.Bytes, aad)
		if e != nil {
			return out, e
		}
		total += len(ciphertext)
		if total > maxImagePreparation {
			return out, errors.New("attachment_limit_exceeded")
		}
		a.CiphertextBytes = len(ciphertext)
		a.CiphertextSHA256 = HashBytes(ciphertext)
		wraps := map[string]string{}
		caller, e := Decode(c.identity.AuthenticationPrivate, 32)
		if e != nil {
			return out, e
		}
		for _, r := range recipients[1:] {
			rid := fmt.Sprint(r.Record["identity_id"])
			if len(p.Recipients) > 0 {
				eligible := false
				for _, row := range p.Recipients {
					if row.BridgeID == rid && row.Eligible {
						eligible = true
						break
					}
				}
				if !eligible {
					continue
				}
			}
			ridkey := fmt.Sprint(r.Record["content_key_id"])
			wrap, e := wrapImage(dataKey, caller, r, a)
			if e != nil {
				return out, e
			}
			wraps["bridge:"+rid+":"+ridkey] = wrap
		}
		zeroBytes(caller)
		zeroBytes(dataKey)
		if len(wraps) == 0 {
			return out, errors.New("no eligible Bridge can receive an image key")
		}
		out.Manifest.Attachments = append(out.Manifest.Attachments, a)
		out.Binding.Attachments = append(out.Binding.Attachments, client.ProtectedAttachment{AttachmentID: id, Ordinal: ordinal, PlaintextSHA256: plaintext, BlobNonce: Encode(nonce), KeyWraps: wraps})
		out.Uploads = append(out.Uploads, client.AttachmentUpload{SchemaVersion: SchemaVersion, PreparationID: preparationID, AttachmentID: id, RecipientSetHash: hash, Descriptor: a, CiphertextSHA256: a.CiphertextSHA256, Ciphertext: Encode(ciphertext)})
	}
	if e := ValidateImageManifest(out.Manifest); e != nil {
		return out, e
	}
	out.Binding.Manifest = out.Manifest
	out.Binding.ClearManifestSHA256, e = imageHash(out.Manifest)
	if e != nil {
		return out, e
	}
	if e = c.write(ctx, key, out); e != nil {
		return out, e
	}
	return out, nil
}
func valueOrNil(v string) any {
	if v == "" {
		return nil
	}
	return v
}
func validateImageBinding(b client.ProtectedImageBinding) error {
	if e := ValidateImageManifest(b.Manifest); e != nil {
		return e
	}
	hash, e := imageHash(b.Manifest)
	if e != nil || hash != b.ClearManifestSHA256 || len(b.Attachments) != len(b.Manifest.Attachments) {
		return errors.New("attachment_binding_invalid")
	}
	for i, a := range b.Attachments {
		d := b.Manifest.Attachments[i]
		if a.AttachmentID != d.AttachmentID || a.Ordinal != i || a.Ordinal != d.Ordinal {
			return errors.New("attachment_binding_invalid")
		}
		if _, e := Decode(a.PlaintextSHA256, 32); e != nil {
			return errors.New("attachment_digest_invalid")
		}
		if _, e := Decode(a.BlobNonce, 12); e != nil {
			return errors.New("attachment_digest_invalid")
		}
		if len(a.KeyWraps) == 0 {
			return errors.New("recipient_scope_invalid")
		}
		for key, wrap := range a.KeyWraps {
			parts := strings.Split(key, ":")
			if len(parts) != 3 || parts[0] != "bridge" || !canonicalUUID(parts[1]) {
				return errors.New("recipient_scope_invalid")
			}
			if _, e := Decode(parts[2], 32); e != nil {
				return errors.New("recipient_scope_invalid")
			}
			pieces := strings.Split(wrap, ".")
			if len(pieces) != 2 {
				return errors.New("attachment_digest_invalid")
			}
			if _, e := Decode(pieces[0], 32); e != nil {
				return errors.New("attachment_digest_invalid")
			}
			if _, e := Decode(pieces[1], 48); e != nil {
				return errors.New("attachment_digest_invalid")
			}
		}
	}
	return nil
}
