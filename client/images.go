package client

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
)

type ImageInput struct {
	Bytes    []byte `json:"bytes"`
	MIMEType string `json:"mime_type,omitempty"`
}
type ImageDescriptor struct {
	AttachmentID     string `json:"attachment_id"`
	Ordinal          int    `json:"ordinal"`
	MIMEType         string `json:"mime_type"`
	CiphertextBytes  int    `json:"ciphertext_bytes"`
	DecodedBytes     int    `json:"decoded_bytes"`
	Width            int    `json:"width"`
	Height           int    `json:"height"`
	CiphertextSHA256 string `json:"ciphertext_sha256"`
	RecipientSetHash string `json:"recipient_set_hash"`
}
type ImageManifest struct {
	SchemaVersion            string            `json:"schema_version"`
	OperationManifestVersion int               `json:"operation_manifest_version"`
	Task                     string            `json:"task"`
	Operation                string            `json:"operation"`
	InputModalities          []string          `json:"input_modalities"`
	OutputModalities         []string          `json:"output_modalities"`
	RequiredCapabilities     []string          `json:"required_capabilities"`
	ContextRequiresImage     bool              `json:"context_requires_image"`
	Attachments              []ImageDescriptor `json:"attachments"`
}
type ProtectedAttachment struct {
	AttachmentID    string            `json:"attachment_id"`
	Ordinal         int               `json:"ordinal"`
	PlaintextSHA256 string            `json:"plaintext_sha256"`
	BlobNonce       string            `json:"blob_nonce"`
	KeyWraps        map[string]string `json:"key_wraps,omitempty"`
}
type ProtectedImageBinding struct {
	ClearManifestSHA256 string                `json:"clear_manifest_sha256"`
	Manifest            ImageManifest         `json:"manifest"`
	Attachments         []ProtectedAttachment `json:"attachments"`
}
type AttachmentUpload struct {
	SchemaVersion    string          `json:"schema_version"`
	PreparationID    string          `json:"preparation_id"`
	AttachmentID     string          `json:"attachment_id"`
	RecipientSetHash string          `json:"recipient_set_hash"`
	Descriptor       ImageDescriptor `json:"descriptor"`
	CiphertextSHA256 string          `json:"ciphertext_sha256"`
	Ciphertext       string          `json:"ciphertext"`
}
type AttachmentReceipt struct {
	SchemaVersion  string `json:"schema_version"`
	ConversationID string `json:"conversation_id"`
	PreparationID  string `json:"preparation_id"`
	AttachmentID   string `json:"attachment_id"`
	State          string `json:"state"`
	ExpiresAt      string `json:"expires_at"`
}
type PreparationRecipient struct {
	BridgeID              string `json:"bridge_id"`
	SignedRecord          string `json:"signed_record"`
	SignedRecordSignature string `json:"signed_record_signature"`
	Eligible              bool   `json:"eligible"`
}

func (c *Client) StageAttachment(ctx context.Context, preparationID string, upload AttachmentUpload) (AttachmentReceipt, error) {
	if !validUUID(preparationID) || !validUUID(upload.AttachmentID) || upload.PreparationID != preparationID {
		return AttachmentReceipt{}, errors.New("invalid attachment or preparation ID")
	}
	if upload.SchemaVersion != SchemaVersion || upload.Ciphertext == "" || upload.CiphertextSHA256 == "" || upload.RecipientSetHash == "" || upload.Descriptor.AttachmentID != upload.AttachmentID || upload.Descriptor.RecipientSetHash != upload.RecipientSetHash || upload.Descriptor.CiphertextSHA256 != upload.CiphertextSHA256 {
		return AttachmentReceipt{}, errors.New("invalid attachment upload binding")
	}
	if _, e := base64.RawURLEncoding.DecodeString(upload.RecipientSetHash); e != nil {
		return AttachmentReceipt{}, errors.New("invalid attachment recipient digest")
	}
	ciphertext, e := base64.RawURLEncoding.DecodeString(upload.Ciphertext)
	if e != nil {
		return AttachmentReceipt{}, errors.New("invalid attachment ciphertext")
	}
	sum := sha256.Sum256(ciphertext)
	if base64.RawURLEncoding.EncodeToString(sum[:]) != upload.CiphertextSHA256 {
		return AttachmentReceipt{}, errors.New("invalid attachment ciphertext digest")
	}
	if upload.Descriptor.CiphertextBytes != len(ciphertext) {
		return AttachmentReceipt{}, errors.New("invalid attachment ciphertext length")
	}
	var out AttachmentReceipt
	err := c.request(ctx, http.MethodPost, "jobs/preparations/"+url.PathEscape(preparationID)+"/attachments", upload, nil, &out)
	if err == nil && (out.SchemaVersion != SchemaVersion || out.PreparationID != preparationID || out.AttachmentID != upload.AttachmentID || out.ConversationID == "" || out.State == "" || out.ExpiresAt == "") {
		return AttachmentReceipt{}, errors.New("invalid attachment receipt binding")
	}
	return out, err
}
func (c *Client) DeleteAttachment(ctx context.Context, preparationID, attachmentID string) error {
	if !validUUID(preparationID) || !validUUID(attachmentID) {
		return errors.New("invalid attachment or preparation ID")
	}
	return c.request(ctx, http.MethodDelete, "jobs/preparations/"+url.PathEscape(preparationID)+"/attachments/"+url.PathEscape(attachmentID), nil, nil, &struct{}{})
}
