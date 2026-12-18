package crypto

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	_ "image/jpeg"
	_ "image/png"
	"io"
	"strings"

	"github.com/kliques/kliques-go/client"
	_ "golang.org/x/image/webp"
)

const maxImageBytes = 10_485_760
const maxImagePreparation = 41_943_040

type SanitizedImage struct {
	Bytes         []byte
	MIMEType      string
	Width, Height int
}

func ImageManifest(attachments []client.ImageDescriptor) client.ImageManifest {
	if attachments == nil {
		attachments = []client.ImageDescriptor{}
	}
	return client.ImageManifest{SchemaVersion: SchemaVersion, OperationManifestVersion: 1, Task: "chat", Operation: "image-chat", InputModalities: []string{"text", "image"}, OutputModalities: []string{"text"}, RequiredCapabilities: []string{"textInput", "imageInput", "textOutput"}, ContextRequiresImage: true, Attachments: attachments}
}
func ValidateImageManifest(m client.ImageManifest) error {
	if m.SchemaVersion != SchemaVersion || m.OperationManifestVersion != 1 {
		return errors.New("unsupported_media_schema")
	}
	if m.Task != "chat" || m.Operation != "image-chat" || strings.Join(m.InputModalities, ",") != "text,image" || strings.Join(m.OutputModalities, ",") != "text" {
		return errors.New("unsupported_operation")
	}
	if strings.Join(m.RequiredCapabilities, ",") != "textInput,imageInput,textOutput" {
		return errors.New("required_capabilities_invalid")
	}
	if !m.ContextRequiresImage {
		return errors.New("context_requirement_invalid")
	}
	if len(m.Attachments) < 1 || len(m.Attachments) > 4 {
		return errors.New("attachment_count_exceeded")
	}
	seen := map[string]bool{}
	total := 0
	for i, a := range m.Attachments {
		if !canonicalUUID(a.AttachmentID) || seen[a.AttachmentID] || a.Ordinal != i {
			return errors.New("attachment_ordinal_invalid")
		}
		seen[a.AttachmentID] = true
		if a.MIMEType != "image/jpeg" && a.MIMEType != "image/png" && a.MIMEType != "image/webp" {
			return errors.New("attachment_type_unsupported")
		}
		if a.CiphertextBytes < 1 || a.DecodedBytes < 1 || a.DecodedBytes > maxImageBytes || a.Width < 1 || a.Height < 1 || a.Width > 8192 || a.Height > 8192 || int64(a.Width)*int64(a.Height) > 40_000_000 {
			return errors.New("attachment_limit_exceeded")
		}
		total += a.CiphertextBytes
		if total > maxImagePreparation {
			return errors.New("attachment_limit_exceeded")
		}
		if _, e := Decode(a.CiphertextSHA256, 32); e != nil {
			return errors.New("attachment_digest_invalid")
		}
		if _, e := Decode(a.RecipientSetHash, 32); e != nil {
			return errors.New("attachment_digest_invalid")
		}
	}
	return nil
}
func canonicalUUID(s string) bool {
	if len(s) != 36 || s == "00000000-0000-0000-0000-000000000000" {
		return false
	}
	for i, c := range s {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
			continue
		}
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
func SanitizeImage(input client.ImageInput) (SanitizedImage, error) {
	var out SanitizedImage
	d := input.Bytes
	if len(d) == 0 || len(d) > maxImageBytes {
		return out, errors.New("attachment_limit_exceeded")
	}
	var e error
	switch {
	case len(d) >= 2 && d[0] == 255 && d[1] == 216:
		out.MIMEType = "image/jpeg"
		parts := [][]byte{d[:2]}
		offset := 2
		for offset < len(d) {
			if d[offset] != 255 {
				break
			}
			if offset+1 >= len(d) {
				return out, errors.New("malformed JPEG image")
			}
			marker := d[offset+1]
			if marker == 218 || marker == 217 {
				break
			}
			if marker == 1 || marker >= 208 && marker <= 215 || marker == 255 {
				parts = append(parts, d[offset:offset+2])
				offset += 2
				continue
			}
			if offset+4 > len(d) {
				return out, errors.New("malformed JPEG image")
			}
			size := int(d[offset+2])<<8 | int(d[offset+3])
			if size < 2 || offset+2+size > len(d) {
				return out, errors.New("malformed JPEG image")
			}
			seg := d[offset : offset+2+size]
			if marker != 225 || len(seg) < 10 || string(seg[4:10]) != "Exif\x00\x00" {
				parts = append(parts, seg)
			}
			offset += 2 + size
		}
		if offset < len(d) {
			parts = append(parts, d[offset:])
		}
		out.Bytes = bytes.Join(parts, nil)
	case len(d) >= 8 && bytes.Equal(d[:8], []byte{137, 80, 78, 71, 13, 10, 26, 10}):
		out.MIMEType = "image/png"
		parts := [][]byte{d[:8]}
		offset := 8
		ended := false
		for offset+12 <= len(d) {
			size := uint64(binary.BigEndian.Uint32(d[offset : offset+4]))
			if size > uint64(len(d)-offset-12) {
				return out, errors.New("malformed PNG image")
			}
			n := int(size) + 12
			name := string(d[offset+4 : offset+8])
			if name != "eXIf" {
				parts = append(parts, d[offset:offset+n])
			}
			offset += n
			if name == "IEND" {
				ended = true
				break
			}
		}
		if !ended || offset != len(d) {
			return out, errors.New("malformed PNG image")
		}
		out.Bytes = bytes.Join(parts, nil)
	case len(d) >= 12 && string(d[:4]) == "RIFF" && string(d[8:12]) == "WEBP":
		out.MIMEType = "image/webp"
		if uint64(binary.LittleEndian.Uint32(d[4:8]))+8 != uint64(len(d)) {
			return out, errors.New("malformed WebP image")
		}
		parts := [][]byte{append([]byte(nil), d[:12]...)}
		offset := 12
		for offset+8 <= len(d) {
			size := uint64(binary.LittleEndian.Uint32(d[offset+4 : offset+8]))
			n := 8 + size + (size % 2)
			if n > uint64(len(d)-offset) {
				return out, errors.New("malformed WebP image")
			}
			if string(d[offset:offset+4]) != "EXIF" {
				parts = append(parts, d[offset:offset+int(n)])
			}
			offset += int(n)
		}
		if offset != len(d) {
			return out, errors.New("malformed WebP image")
		}
		out.Bytes = bytes.Join(parts, nil)
		if len(out.Bytes) != len(d) {
			binary.LittleEndian.PutUint32(out.Bytes[4:8], uint32(len(out.Bytes)-8))
		}
	default:
		return out, errors.New("attachment_type_unsupported")
	}
	if input.MIMEType != "" && input.MIMEType != out.MIMEType {
		return out, errors.New("attachment_type_unsupported")
	}
	cfg, format, e := image.DecodeConfig(bytes.NewReader(out.Bytes))
	if e != nil {
		return out, fmt.Errorf("invalid image: %w", e)
	}
	if format != strings.TrimPrefix(out.MIMEType, "image/") {
		return out, errors.New("attachment_type_unsupported")
	}
	if cfg.Width < 1 || cfg.Height < 1 || cfg.Width > 8192 || cfg.Height > 8192 || int64(cfg.Width)*int64(cfg.Height) > 40_000_000 {
		return out, errors.New("attachment_limit_exceeded")
	}
	out.Width = cfg.Width
	out.Height = cfg.Height
	_, _, e = image.Decode(bytes.NewReader(out.Bytes))
	if e != nil {
		return out, fmt.Errorf("invalid image: %w", e)
	}
	return out, nil
}
func imageRandom(n int) ([]byte, error) {
	b := make([]byte, n)
	_, e := io.ReadFull(rand.Reader, b)
	return b, e
}
func imageHash(m client.ImageManifest) (string, error) { return HashJSON(m) }
func imageAAD(a client.ImageDescriptor, plaintext string) ([]byte, error) {
	return CanonicalJSON(map[string]any{"domain": "kliques-image-chat-attachment-v1", "attachment_id": a.AttachmentID, "ordinal": a.Ordinal, "mime_type": a.MIMEType, "decoded_bytes": a.DecodedBytes, "width": a.Width, "height": a.Height, "plaintext_sha256": plaintext})
}

var attachmentHPKEInfo, _ = CanonicalJSON("kliques-image-chat-attachment-hpke-v1")

func sealImage(key, nonce, plaintext, aad []byte) ([]byte, error) {
	return aesGCMEncrypt(key, nonce, plaintext, aad)
}
func wrapImage(dataKey, caller []byte, record RecipientRecord, a client.ImageDescriptor) (string, error) {
	public, e := Decode(fmt.Sprint(record.Record["content_public"]), 32)
	if e != nil {
		return "", e
	}
	id := fmt.Sprint(record.Record["identity_id"])
	keyID := fmt.Sprint(record.Record["content_key_id"])
	aad, e := CanonicalJSON(map[string]any{"domain": "kliques-image-chat-attachment-wrap-v1", "attachment_id": a.AttachmentID, "recipient_id": id, "recipient_kind": "bridge", "content_key_id": keyID, "recipient_set_hash": a.RecipientSetHash})
	if e != nil {
		return "", e
	}
	enc, ct, e := hpkeSealInfo(public, caller, dataKey, attachmentHPKEInfo, aad)
	if e != nil {
		return "", e
	}
	return Encode(enc) + "." + Encode(ct), nil
}
func OpenImageAttachment(dataKey, nonce, ciphertext []byte, descriptor client.ImageDescriptor, plaintextHash string) ([]byte, error) {
	aad, e := imageAAD(descriptor, plaintextHash)
	if e != nil {
		return nil, e
	}
	plain, e := aesGCMDecrypt(dataKey, nonce, ciphertext, aad)
	if e != nil {
		return nil, e
	}
	if HashBytes(plain) != plaintextHash {
		return nil, errors.New("attachment_digest_invalid")
	}
	return plain, nil
}

// ValidateImageManifestJSON also rejects unknown fields and noncanonical numeric spellings.
func ValidateImageManifestJSON(data []byte) (client.ImageManifest, error) {
	var manifest client.ImageManifest
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var raw any
	if e := dec.Decode(&raw); e != nil {
		return manifest, errors.New("unsupported_media_schema")
	}
	obj, ok := raw.(map[string]any)
	if !ok {
		return manifest, errors.New("unsupported_media_schema")
	}
	allowed := map[string]bool{"schema_version": true, "operation_manifest_version": true, "task": true, "operation": true, "input_modalities": true, "output_modalities": true, "required_capabilities": true, "context_requires_image": true, "attachments": true}
	for key := range obj {
		if !allowed[key] {
			return manifest, errors.New("manifest_field_unsupported")
		}
	}
	if value, exists := obj["operation_manifest_version"]; exists {
		if n, ok := value.(json.Number); !ok || n.String() != "1" {
			return manifest, errors.New("unsupported_media_schema")
		}
	}
	if arr, ok := obj["attachments"].([]any); ok {
		allowed := map[string]bool{"attachment_id": true, "ordinal": true, "mime_type": true, "ciphertext_bytes": true, "decoded_bytes": true, "width": true, "height": true, "ciphertext_sha256": true, "recipient_set_hash": true}
		for _, item := range arr {
			row, ok := item.(map[string]any)
			if !ok {
				return manifest, errors.New("attachment_binding_invalid")
			}
			for key := range row {
				if !allowed[key] {
					return manifest, errors.New("manifest_field_unsupported")
				}
			}
			for _, key := range []string{"ordinal", "ciphertext_bytes", "decoded_bytes", "width", "height"} {
				if v, exists := row[key]; exists {
					n, ok := v.(json.Number)
					if !ok || !canonicalIntegerSyntax(n.String()) {
						return manifest, errors.New("attachment_limit_exceeded")
					}
				}
			}
		}
	}
	if e := json.Unmarshal(data, &manifest); e != nil {
		return manifest, errors.New("unsupported_media_schema")
	}
	return manifest, ValidateImageManifest(manifest)
}
