package client

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"testing"
	"time"
)

func TestWebhookLifecycleRoutes(t *testing.T) {
	const webhookID = "wh_123"
	const deliveryID = "del_456"
	var paths []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.Method+" "+r.URL.RequestURI())
		if got := r.Header.Get("Authorization"); got != "Bearer test-key" {
			t.Errorf("Authorization = %q", got)
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/external/v1/webhooks":
			if r.Method == http.MethodPost {
				var request CreateWebhookRequest
				if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
					t.Error(err)
				}
				if request.EventVersion != "1" || len(request.EventTypes) != 1 {
					t.Errorf("unexpected create request: %#v", request)
				}
				_, _ = w.Write([]byte(`{"subscription_id":"wh_123","signing_key_id":"key_123","signing_secret":"secret","subscription":{"subscription_id":"wh_123","url":"https://example.test/hook","event_types":["job.completed"],"event_version":"1","enabled":true}}`))
				return
			}
			_, _ = w.Write([]byte(`{"items":[{"webhook_id":"wh_123","url":"https://example.test/hook","event_types":["job.completed"],"event_version":"1","enabled":true}],"next_cursor":"next"}`))
		case "/external/v1/webhooks/wh_123/revoke":
			if r.Method != http.MethodPost {
				t.Errorf("revoke method = %s", r.Method)
			}
			_, _ = w.Write([]byte(`{"subscription_id":"wh_123"}`))
		case "/external/v1/webhooks/wh_123":
			_, _ = w.Write([]byte(`{"webhook_id":"wh_123","url":"https://example.test/hook","event_types":["job.completed"],"event_version":"1","enabled":false}`))
		case "/external/v1/webhooks/wh_123/rotate-secret":
			_, _ = w.Write([]byte(`{"webhook_id":"wh_123","signing_key_id":"key_new","signing_secret":"secret","overlap_ends_at":"2026-01-02T00:00:00Z"}`))
		case "/external/v1/webhooks/wh_123/test":
			_, _ = w.Write([]byte(`{"delivery_id":"del_test","webhook_id":"wh_123","event_id":"evt_test","event_type":"webhook.test","state":"pending"}`))
		case "/external/v1/webhooks/wh_123/deliveries":
			_, _ = w.Write([]byte(`{"deliveries":[{"delivery_id":"del_456","webhook_id":"wh_123","event_id":"evt_1","event_type":"job.completed","state":"delivered"}]}`))
		case "/external/v1/webhooks/wh_123/deliveries/del_456":
			_, _ = w.Write([]byte(`{"delivery_id":"del_456","webhook_id":"wh_123","event_id":"evt_1","event_type":"job.completed","state":"delivered","attempts":[]}`))
		case "/external/v1/webhooks/wh_123/deliveries/del_456/redeliver":
			if r.Header.Get("Idempotency-Key") != "replay-key" {
				t.Errorf("Idempotency-Key = %q", r.Header.Get("Idempotency-Key"))
			}
			_, _ = w.Write([]byte(`{"delivery_id":"del_789","webhook_id":"wh_123","event_id":"evt_1","event_type":"job.completed","state":"pending"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	client, err := New(Options{BaseURL: server.URL, APIKey: "test-key"})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	created, err := client.CreateWebhook(ctx, CreateWebhookRequest{URL: "https://example.test/hook", EventTypes: []string{"job.completed"}, EventVersion: "1"})
	if err != nil || created.Subscription == nil || created.Subscription.WebhookID != webhookID {
		t.Fatalf("CreateWebhook = %#v, %v", created, err)
	}
	listed, err := client.ListWebhooks(ctx, "cursor value")
	if err != nil || len(listed.Items) != 1 || listed.NextCursor != "next" {
		t.Fatalf("ListWebhooks = %#v, %v", listed, err)
	}
	if _, err = client.GetWebhook(ctx, webhookID); err != nil {
		t.Fatal(err)
	}
	if _, err = client.UpdateWebhook(ctx, webhookID, UpdateWebhookRequest{Enabled: boolPointer(false)}); err != nil {
		t.Fatal(err)
	}
	if _, err = client.RotateWebhookSecret(ctx, webhookID); err != nil {
		t.Fatal(err)
	}
	if _, err = client.TestWebhook(ctx, webhookID); err != nil {
		t.Fatal(err)
	}
	deliveries, err := client.ListWebhookDeliveries(ctx, webhookID)
	if err != nil || len(deliveries.Deliveries) != 1 {
		t.Fatalf("ListWebhookDeliveries = %#v, %v", deliveries, err)
	}
	if _, err = client.GetWebhookDelivery(ctx, webhookID, deliveryID); err != nil {
		t.Fatal(err)
	}
	if _, err = client.RedeliverWebhook(ctx, webhookID, deliveryID, "replay-key"); err != nil {
		t.Fatal(err)
	}
	if err = client.RevokeWebhook(ctx, webhookID); err != nil {
		t.Fatal(err)
	}
	if err = client.DeleteWebhook(ctx, webhookID); err != nil {
		t.Fatal(err)
	}
	if err = client.RevokeWebhookSubscription(ctx, webhookID); err != nil {
		t.Fatal(err)
	}
	if err = client.DeleteWebhookSubscription(ctx, webhookID); err != nil {
		t.Fatal(err)
	}
	if len(paths) != 13 {
		t.Fatalf("request paths = %#v", paths)
	}
	if paths[1] != "GET /external/v1/webhooks?cursor=cursor+value" {
		t.Fatalf("cursor was not encoded: %q", paths[1])
	}
	for _, path := range paths[9:] {
		if path != "POST /external/v1/webhooks/wh_123/revoke" {
			t.Fatalf("revoke path = %q", path)
		}
	}
}

func TestWebhookVerificationPositiveNegativeTamperAndTolerance(t *testing.T) {
	now := time.Unix(1_797_309_000, 0)
	body := []byte(`{"event_id":"evt_123","state":"completed"}`)
	secret := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	sign := webhookTestSignature("evt_123", now.Unix(), body, []byte("0123456789abcdef0123456789abcdef"))
	secrets := map[string]string{"key_123": secret}
	if err := VerifyWebhookSignatureAt(body, "evt_123", strconv.FormatInt(now.Unix(), 10), "v1=key_123:"+sign, secrets, now); err != nil {
		t.Fatal(err)
	}
	for name, test := range map[string]struct {
		body      []byte
		eventID   string
		timestamp int64
		signature string
	}{
		"tampered body":     {[]byte(`{"event_id":"evt_123","state":"failed"}`), "evt_123", now.Unix(), "v1=key_123:" + sign},
		"tampered event id": {body, "evt_456", now.Unix(), "v1=key_123:" + sign},
		"stale":             {body, "evt_123", now.Add(-301 * time.Second).Unix(), "v1=key_123:" + webhookTestSignature("evt_123", now.Add(-301*time.Second).Unix(), body, []byte("0123456789abcdef0123456789abcdef"))},
		"future":            {body, "evt_123", now.Add(301 * time.Second).Unix(), "v1=key_123:" + webhookTestSignature("evt_123", now.Add(301*time.Second).Unix(), body, []byte("0123456789abcdef0123456789abcdef"))},
	} {
		t.Run(name, func(t *testing.T) {
			if err := VerifyWebhookSignatureAt(test.body, test.eventID, strconv.FormatInt(test.timestamp, 10), test.signature, secrets, now); err == nil {
				t.Fatal("verification unexpectedly succeeded")
			}
		})
	}
	for _, timestamp := range []int64{now.Add(-300 * time.Second).Unix(), now.Add(300 * time.Second).Unix()} {
		if err := VerifyWebhookSignatureAt(body, "evt_123", strconv.FormatInt(timestamp, 10), "v1=key_123:"+webhookTestSignature("evt_123", timestamp, body, []byte("0123456789abcdef0123456789abcdef")), secrets, now); err != nil {
			t.Fatalf("300 second boundary rejected: %v", err)
		}
	}
}

func TestWebhookVerificationMatchesSharedVector(t *testing.T) {
	fixture, err := os.ReadFile("../testdata/webhook-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		Secret    string `json:"secret"`
		KeyID     string `json:"key_id"`
		Body      string `json:"body"`
		Timestamp string `json:"timestamp"`
		Signature string `json:"signature"`
		Event     struct {
			EventID string `json:"event_id"`
		} `json:"event"`
	}
	if err = json.Unmarshal(fixture, &vector); err != nil {
		t.Fatal(err)
	}
	timestamp, err := strconv.ParseInt(vector.Timestamp, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	if err = VerifyWebhookSignatureAt([]byte(vector.Body), vector.Event.EventID,
		vector.Timestamp, "v1="+vector.KeyID+":"+vector.Signature,
		map[string]string{vector.KeyID: vector.Secret}, time.Unix(timestamp, 0)); err != nil {
		t.Fatal(err)
	}
}

func TestWebhookVerificationRejectsMalformedAndAcceptsRotationOverlap(t *testing.T) {
	now := time.Unix(1_797_309_000, 0)
	body := []byte(` {"event_id":"evt_123"} `)
	oldRaw := []byte("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	newRaw := []byte("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
	oldSecret := base64.StdEncoding.EncodeToString(oldRaw)
	newSecret := base64.StdEncoding.EncodeToString(newRaw)
	oldSignature := "v1=key_old:" + webhookTestSignature("evt_123", now.Unix(), body, oldRaw)
	newSignature := "v1=key_new:" + webhookTestSignature("evt_123", now.Unix(), body, newRaw)

	for _, signature := range []string{oldSignature, newSignature, oldSignature + ", " + newSignature} {
		if err := VerifyWebhookSignatureAt(body, "evt_123", strconv.FormatInt(now.Unix(), 10), signature, map[string]string{"key_old": oldSecret, "key_new": newSecret}, now); err != nil {
			t.Fatalf("rotation overlap rejected %q: %v", signature, err)
		}
	}
	malformed := []string{
		"",
		"v2=key_old:" + webhookTestSignature("evt_123", now.Unix(), body, oldRaw),
		"v1=key_old:not-base64",
		"v1=key_old:" + webhookTestSignature("evt_123", now.Unix(), body, oldRaw) + ",v1=key_old:" + webhookTestSignature("evt_123", now.Unix(), body, oldRaw),
		"v1=key_unknown:" + webhookTestSignature("evt_123", now.Unix(), body, oldRaw),
	}
	for _, signature := range malformed {
		if err := VerifyWebhookSignatureAt(body, "evt_123", strconv.FormatInt(now.Unix(), 10), signature, map[string]string{"key_old": oldSecret}, now); err == nil {
			t.Fatalf("malformed signature accepted: %q", signature)
		}
	}

	headers := http.Header{}
	headers.Add(WebhookIDHeader, "evt_123")
	headers.Add(WebhookIDHeader, "evt_456")
	headers.Set(WebhookTimestampHeader, strconv.FormatInt(now.Unix(), 10))
	headers.Set(WebhookSignatureHeader, oldSignature)
	if err := VerifyWebhookRequestAt(headers, body, map[string]string{"key_old": oldSecret}, now); err == nil {
		t.Fatal("duplicate event header accepted")
	}
}

func webhookTestSignature(eventID string, timestamp int64, body, secret []byte) string {
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(eventID + "." + strconv.FormatInt(timestamp, 10) + "."))
	_, _ = mac.Write(body)
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

func boolPointer(value bool) *bool { return &value }
