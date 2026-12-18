package client

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"testing"
)

func TestAttachmentStageAndDelete(t *testing.T) {
	id := NewUUID()
	a := NewUUID()
	calls := 0
	c, s := testClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Header.Get("Authorization") != "Bearer test-key" {
			t.Fatal("missing authorization")
		}
		switch r.Method {
		case http.MethodPost:
			if r.URL.Path != "/external/v1/jobs/preparations/"+id+"/attachments" {
				t.Fatal(r.URL.Path)
			}
			var body AttachmentUpload
			if e := json.NewDecoder(r.Body).Decode(&body); e != nil || body.AttachmentID != a || body.Ciphertext != "YWJj" {
				t.Fatal(body, e)
			}
			_ = json.NewEncoder(w).Encode(AttachmentReceipt{SchemaVersion: SchemaVersion, ConversationID: id, PreparationID: id, AttachmentID: a, State: "staged", ExpiresAt: "now"})
		case http.MethodDelete:
			if r.URL.Path != "/external/v1/jobs/preparations/"+id+"/attachments/"+a {
				t.Fatal(r.URL.Path)
			}
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer s.Close()
	hash := sha256.Sum256([]byte("abc"))
	digest := base64.RawURLEncoding.EncodeToString(hash[:])
	upload := AttachmentUpload{SchemaVersion: SchemaVersion, PreparationID: id, AttachmentID: a, RecipientSetHash: digest, Descriptor: ImageDescriptor{AttachmentID: a, RecipientSetHash: digest, CiphertextSHA256: digest, CiphertextBytes: 3}, CiphertextSHA256: digest, Ciphertext: "YWJj"}
	if _, e := c.StageAttachment(context.Background(), id, upload); e != nil {
		t.Fatal(e)
	}
	if e := c.DeleteAttachment(context.Background(), id, a); e != nil {
		t.Fatal(e)
	}
	if calls != 2 {
		t.Fatal(calls)
	}
}
