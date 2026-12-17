package client

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	WebhookIDHeader        = "Kliques-Webhook-Id"
	WebhookTimestampHeader = "Kliques-Webhook-Timestamp"
	WebhookSignatureHeader = "Kliques-Webhook-Signature"
	WebhookTimestampWindow = 300 * time.Second
)

// WebhookEvent is the versioned metadata delivered to a webhook receiver.
// The signed body must be verified before unmarshalling it into this type.
type WebhookEvent struct {
	EventID         string     `json:"event_id"`
	EventType       string     `json:"event_type"`
	EventVersion    string     `json:"event_version"`
	AccountID       string     `json:"account_id"`
	JobID           *string    `json:"job_id"`
	ResultID        *string    `json:"result_id"`
	State           JobState   `json:"state"`
	ResultAvailable *bool      `json:"result_available"`
	ResultExpiresAt *time.Time `json:"result_expires_at"`
	OccurredAt      time.Time  `json:"occurred_at"`
}

type CreateWebhookSubscriptionRequest struct {
	URL          string   `json:"url"`
	EventTypes   []string `json:"event_types"`
	EventVersion string   `json:"event_version"`
}

type CreateWebhookRequest = CreateWebhookSubscriptionRequest

type UpdateWebhookSubscriptionRequest struct {
	Enabled    *bool    `json:"enabled,omitempty"`
	EventTypes []string `json:"event_types,omitempty"`
}

type UpdateWebhookRequest = UpdateWebhookSubscriptionRequest

type WebhookDeliverySummary struct {
	Total     int `json:"total"`
	Queued    int `json:"queued"`
	Pending   int `json:"pending"`
	InFlight  int `json:"in_flight"`
	Delivered int `json:"delivered"`
	Failed    int `json:"failed"`
	Exhausted int `json:"exhausted"`
	Cancelled int `json:"cancelled"`
}

type WebhookSubscription struct {
	ID                  string                  `json:"id"`
	WebhookID           string                  `json:"webhook_id"`
	SubscriptionID      string                  `json:"subscription_id"`
	AccountID           string                  `json:"account_id"`
	URL                 string                  `json:"url"`
	EventTypes          []string                `json:"event_types"`
	EventVersion        string                  `json:"event_version"`
	Enabled             bool                    `json:"enabled"`
	Deleted             *bool                   `json:"deleted,omitempty"`
	CreatedBy           string                  `json:"created_by"`
	SigningKeyID        string                  `json:"signing_key_id,omitempty"`
	OverlapSigningKeyID string                  `json:"overlap_signing_key_id,omitempty"`
	CreatedAt           *time.Time              `json:"created_at,omitempty"`
	UpdatedAt           *time.Time              `json:"updated_at,omitempty"`
	DeletedAt           *time.Time              `json:"deleted_at,omitempty"`
	DeliverySummary     *WebhookDeliverySummary `json:"delivery_summary,omitempty"`
}

type CreateWebhookSubscriptionResponse struct {
	SubscriptionID string               `json:"subscription_id,omitempty"`
	Subscription   *WebhookSubscription `json:"subscription,omitempty"`
	SigningKeyID   string               `json:"signing_key_id"`
	SigningSecret  string               `json:"signing_secret"`
}

type WebhookSecretRotation struct {
	Subscription         *WebhookSubscription `json:"subscription,omitempty"`
	SigningKeyID         string               `json:"signing_key_id"`
	SigningSecret        string               `json:"signing_secret"`
	PreviousSigningKeyID string               `json:"previous_signing_key_id,omitempty"`
	OverlapExpiresAt     *time.Time           `json:"overlap_expires_at,omitempty"`
	PreviousKeyRetiresAt *time.Time           `json:"previous_key_retires_at,omitempty"`
	OverlapEndsAt        *time.Time           `json:"overlap_ends_at,omitempty"`
}

type WebhookListResponse struct {
	Items         []WebhookSubscription `json:"items,omitempty"`
	Webhooks      []WebhookSubscription `json:"webhooks,omitempty"`
	Subscriptions []WebhookSubscription `json:"subscriptions,omitempty"`
	NextCursor    string                `json:"next_cursor,omitempty"`
}

type WebhookDeliveryAttempt struct {
	AttemptNumber       int        `json:"attempt_number"`
	Attempt             int        `json:"attempt,omitempty"`
	SigningKeyID        string     `json:"signing_key_id,omitempty"`
	StartedAt           time.Time  `json:"started_at"`
	CompletedAt         *time.Time `json:"completed_at,omitempty"`
	Outcome             string     `json:"outcome,omitempty"`
	StatusCode          *int       `json:"status_code,omitempty"`
	HTTPStatus          *int       `json:"http_status,omitempty"`
	ResponseStatus      *int       `json:"response_status,omitempty"`
	FailureCode         string     `json:"failure_code,omitempty"`
	Error               string     `json:"error,omitempty"`
	LatencyMilliseconds *int64     `json:"latency_milliseconds,omitempty"`
	NextRetryAt         *time.Time `json:"next_retry_at,omitempty"`
}

type WebhookDelivery struct {
	ID                 string                   `json:"id"`
	DeliveryID         string                   `json:"delivery_id"`
	WebhookID          string                   `json:"webhook_id"`
	SubscriptionID     string                   `json:"subscription_id"`
	EventID            string                   `json:"event_id"`
	EventType          string                   `json:"event_type"`
	State              string                   `json:"state"`
	Status             string                   `json:"status,omitempty"`
	RunKind            string                   `json:"run_kind,omitempty"`
	Disposition        string                   `json:"disposition,omitempty"`
	AttemptCount       int                      `json:"attempt_count"`
	OccurredAt         *time.Time               `json:"occurred_at,omitempty"`
	CreatedAt          *time.Time               `json:"created_at,omitempty"`
	UpdatedAt          *time.Time               `json:"updated_at,omitempty"`
	CompletedAt        *time.Time               `json:"completed_at,omitempty"`
	NextAttemptAt      *time.Time               `json:"next_attempt_at,omitempty"`
	DeadlineAt         *time.Time               `json:"deadline_at,omitempty"`
	ExpiresAt          *time.Time               `json:"expires_at,omitempty"`
	FailureCode        string                   `json:"failure_code,omitempty"`
	LastResponseStatus *int                     `json:"last_response_status,omitempty"`
	ResultAvailable    *bool                    `json:"result_available,omitempty"`
	ResultExpiresAt    *time.Time               `json:"result_expires_at,omitempty"`
	Attempts           []WebhookDeliveryAttempt `json:"attempts,omitempty"`
}

type WebhookDeliveryListResponse struct {
	Items      []WebhookDelivery `json:"items,omitempty"`
	Deliveries []WebhookDelivery `json:"deliveries,omitempty"`
	NextCursor string            `json:"next_cursor,omitempty"`
}

type WebhookSubscriptionCreateRequest = CreateWebhookRequest
type WebhookSubscriptionUpdateRequest = UpdateWebhookRequest
type WebhookSubscriptionListResponse = WebhookListResponse
type WebhookSubscriptionsResponse = WebhookListResponse
type WebhookDeliveriesResponse = WebhookDeliveryListResponse
type Webhook = WebhookSubscription
type WebhookRotation = WebhookSecretRotation
type RotateWebhookSecretResponse = WebhookSecretRotation
type WebhookSubscriptionList = WebhookListResponse
type WebhookDeliveryList = WebhookDeliveryListResponse

func (c *Client) CreateWebhook(ctx context.Context, req CreateWebhookRequest) (CreateWebhookSubscriptionResponse, error) {
	if req.EventVersion == "" {
		req.EventVersion = "1"
	}
	var result CreateWebhookSubscriptionResponse
	err := c.request(ctx, http.MethodPost, "webhooks", req, nil, &result)
	if result.Subscription != nil {
		normalized := normalizeWebhookSubscription(*result.Subscription)
		result.Subscription = &normalized
		if result.SubscriptionID == "" {
			result.SubscriptionID = normalized.WebhookID
		}
	}
	return result, err
}

func (c *Client) CreateWebhookSubscription(ctx context.Context, req CreateWebhookRequest) (CreateWebhookSubscriptionResponse, error) {
	return c.CreateWebhook(ctx, req)
}

func (c *Client) ListWebhooks(ctx context.Context, cursor ...string) (WebhookListResponse, error) {
	path := "webhooks"
	if len(cursor) > 1 {
		return WebhookListResponse{}, errors.New("only one cursor may be supplied")
	}
	if len(cursor) == 1 && cursor[0] != "" {
		path += "?cursor=" + url.QueryEscape(cursor[0])
	}
	var result WebhookListResponse
	err := c.request(ctx, http.MethodGet, path, nil, nil, &result)
	return normalizeWebhookList(result), err
}

func (c *Client) ListWebhookSubscriptions(ctx context.Context, cursor ...string) (WebhookListResponse, error) {
	return c.ListWebhooks(ctx, cursor...)
}

func (c *Client) GetWebhook(ctx context.Context, webhookID string) (WebhookSubscription, error) {
	var result WebhookSubscription
	if err := validateWebhookResourceID(webhookID); err != nil {
		return result, err
	}
	err := c.request(ctx, http.MethodGet, "webhooks/"+url.PathEscape(webhookID), nil, nil, &result)
	return normalizeWebhookSubscription(result), err
}

func (c *Client) GetWebhookSubscription(ctx context.Context, webhookID string) (WebhookSubscription, error) {
	return c.GetWebhook(ctx, webhookID)
}

func (c *Client) UpdateWebhook(ctx context.Context, webhookID string, req UpdateWebhookRequest) (WebhookSubscription, error) {
	var result WebhookSubscription
	if err := validateWebhookResourceID(webhookID); err != nil {
		return result, err
	}
	err := c.request(ctx, http.MethodPatch, "webhooks/"+url.PathEscape(webhookID), req, nil, &result)
	return normalizeWebhookSubscription(result), err
}

func (c *Client) UpdateWebhookSubscription(ctx context.Context, webhookID string, req UpdateWebhookRequest) (WebhookSubscription, error) {
	return c.UpdateWebhook(ctx, webhookID, req)
}

func (c *Client) RevokeWebhook(ctx context.Context, webhookID string) error {
	if err := validateWebhookResourceID(webhookID); err != nil {
		return err
	}
	return c.request(ctx, http.MethodPost, "webhooks/"+url.PathEscape(webhookID)+"/revoke", nil, nil, &struct{}{})
}

func (c *Client) RevokeWebhookSubscription(ctx context.Context, webhookID string) error {
	return c.RevokeWebhook(ctx, webhookID)
}

// Deprecated: Use RevokeWebhook instead.
func (c *Client) DeleteWebhook(ctx context.Context, webhookID string) error {
	return c.RevokeWebhook(ctx, webhookID)
}

// Deprecated: Use RevokeWebhookSubscription instead.
func (c *Client) DeleteWebhookSubscription(ctx context.Context, webhookID string) error {
	return c.RevokeWebhook(ctx, webhookID)
}

func (c *Client) RotateWebhookSecret(ctx context.Context, webhookID string) (WebhookSecretRotation, error) {
	var result WebhookSecretRotation
	if err := validateWebhookResourceID(webhookID); err != nil {
		return result, err
	}
	err := c.request(ctx, http.MethodPost, "webhooks/"+url.PathEscape(webhookID)+"/rotate-secret", nil, nil, &result)
	return result, err
}

func (c *Client) RotateWebhookSigningSecret(ctx context.Context, webhookID string) (WebhookSecretRotation, error) {
	return c.RotateWebhookSecret(ctx, webhookID)
}

func (c *Client) TestWebhook(ctx context.Context, webhookID string) (WebhookDelivery, error) {
	var result WebhookDelivery
	if err := validateWebhookResourceID(webhookID); err != nil {
		return result, err
	}
	err := c.request(ctx, http.MethodPost, "webhooks/"+url.PathEscape(webhookID)+"/test", nil, nil, &result)
	return normalizeWebhookDelivery(result), err
}

func (c *Client) SendWebhookTest(ctx context.Context, webhookID string) (WebhookDelivery, error) {
	return c.TestWebhook(ctx, webhookID)
}

func (c *Client) ListWebhookDeliveries(ctx context.Context, webhookID string, cursor ...string) (WebhookDeliveryListResponse, error) {
	if err := validateWebhookResourceID(webhookID); err != nil {
		return WebhookDeliveryListResponse{}, err
	}
	if len(cursor) > 1 {
		return WebhookDeliveryListResponse{}, errors.New("only one cursor may be supplied")
	}
	path := "webhooks/" + url.PathEscape(webhookID) + "/deliveries"
	if len(cursor) == 1 && cursor[0] != "" {
		path += "?cursor=" + url.QueryEscape(cursor[0])
	}
	var result WebhookDeliveryListResponse
	err := c.request(ctx, http.MethodGet, path, nil, nil, &result)
	for i := range result.Items {
		result.Items[i] = normalizeWebhookDelivery(result.Items[i])
	}
	for i := range result.Deliveries {
		result.Deliveries[i] = normalizeWebhookDelivery(result.Deliveries[i])
	}
	if len(result.Items) == 0 {
		result.Items = result.Deliveries
	}
	if len(result.Deliveries) == 0 {
		result.Deliveries = result.Items
	}
	return result, err
}

func (c *Client) GetWebhookDelivery(ctx context.Context, webhookID, deliveryID string) (WebhookDelivery, error) {
	var result WebhookDelivery
	if err := validateWebhookResourceID(webhookID); err != nil {
		return result, err
	}
	if err := validateWebhookResourceID(deliveryID); err != nil {
		return result, err
	}
	err := c.request(ctx, http.MethodGet, "webhooks/"+url.PathEscape(webhookID)+"/deliveries/"+url.PathEscape(deliveryID), nil, nil, &result)
	return normalizeWebhookDelivery(result), err
}

func (c *Client) RedeliverWebhook(ctx context.Context, webhookID, deliveryID string, idempotencyKey ...string) (WebhookDelivery, error) {
	var result WebhookDelivery
	if err := validateWebhookResourceID(webhookID); err != nil {
		return result, err
	}
	if err := validateWebhookResourceID(deliveryID); err != nil {
		return result, err
	}
	if len(idempotencyKey) > 1 {
		return result, errors.New("only one idempotency key may be supplied")
	}
	key := NewUUID()
	if len(idempotencyKey) == 1 {
		key = idempotencyKey[0]
	}
	if strings.TrimSpace(key) == "" {
		return result, errors.New("idempotency key must not be empty")
	}
	headers := http.Header{"Idempotency-Key": []string{key}}
	err := c.request(ctx, http.MethodPost, "webhooks/"+url.PathEscape(webhookID)+"/deliveries/"+url.PathEscape(deliveryID)+"/redeliver", nil, headers, &result)
	return normalizeWebhookDelivery(result), err
}

func (c *Client) RedeliverWebhookDelivery(ctx context.Context, webhookID, deliveryID string, idempotencyKey ...string) (WebhookDelivery, error) {
	return c.RedeliverWebhook(ctx, webhookID, deliveryID, idempotencyKey...)
}

// WebhookVerifier verifies Kliques webhook request headers against a trusted
// key-ID-to-standard-Base64-secret set. Multiple keys may be supplied during
// a 24-hour signing-key rotation overlap.
type WebhookVerifier struct {
	secrets map[string][]byte
	now     func() time.Time
}

type KliquesWebhookVerifier = WebhookVerifier

func NewWebhookVerifier(secrets map[string]string) (*WebhookVerifier, error) {
	decoded := make(map[string][]byte, len(secrets))
	for keyID, encoded := range secrets {
		if keyID == "" || strings.ContainsAny(keyID, ",:=") {
			return nil, errors.New("invalid webhook signing key ID")
		}
		secret, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil || len(secret) != 32 || base64.StdEncoding.EncodeToString(secret) != encoded {
			return nil, fmt.Errorf("invalid webhook signing secret for key %q", keyID)
		}
		decoded[keyID] = secret
	}
	if len(decoded) == 0 {
		return nil, errors.New("at least one webhook signing secret is required")
	}
	return &WebhookVerifier{secrets: decoded, now: time.Now}, nil
}

func (v *WebhookVerifier) Verify(headers http.Header, rawBody []byte) error {
	return v.verifyAt(headers, rawBody, v.now())
}

func (v *WebhookVerifier) verifyAt(headers http.Header, rawBody []byte, now time.Time) error {
	if v == nil || len(v.secrets) == 0 {
		return errors.New("webhook verifier has no trusted signing keys")
	}
	eventIDs := headers.Values(WebhookIDHeader)
	timestamps := headers.Values(WebhookTimestampHeader)
	signatures := headers.Values(WebhookSignatureHeader)
	if len(eventIDs) != 1 || len(timestamps) != 1 || len(signatures) != 1 {
		return errors.New("webhook requires exactly one event ID, timestamp, and signature header")
	}
	eventID := eventIDs[0]
	timestampText := timestamps[0]
	if eventID == "" || strings.TrimSpace(eventID) != eventID || strings.Contains(eventID, ",") {
		return errors.New("malformed webhook event ID")
	}
	timestamp, err := strconv.ParseInt(timestampText, 10, 64)
	if err != nil || timestampText != strconv.FormatInt(timestamp, 10) {
		return errors.New("malformed webhook timestamp")
	}
	age := now.Sub(time.Unix(timestamp, 0))
	if age > WebhookTimestampWindow || age < -WebhookTimestampWindow {
		return errors.New("webhook timestamp is outside the allowed tolerance")
	}
	entries := strings.Split(signatures[0], ",")
	seen := make(map[string]bool, len(entries))
	verified := false
	for _, entry := range entries {
		entry = strings.TrimSpace(entry)
		if !strings.HasPrefix(entry, "v1=") || strings.Count(entry, ":") != 1 {
			return errors.New("malformed webhook signature header")
		}
		pair := strings.SplitN(strings.TrimPrefix(entry, "v1="), ":", 2)
		keyID, encodedSignature := pair[0], pair[1]
		if keyID == "" || encodedSignature == "" || seen[keyID] {
			return errors.New("malformed webhook signature header")
		}
		seen[keyID] = true
		actual, err := base64.StdEncoding.DecodeString(encodedSignature)
		if err != nil || len(actual) != sha256.Size || base64.StdEncoding.EncodeToString(actual) != encodedSignature {
			return errors.New("malformed webhook signature header")
		}
		secret, trusted := v.secrets[keyID]
		if !trusted {
			continue
		}
		mac := hmac.New(sha256.New, secret)
		_, _ = mac.Write([]byte(eventID + "." + timestampText + "."))
		_, _ = mac.Write(rawBody)
		if hmac.Equal(mac.Sum(nil), actual) {
			verified = true
		}
	}
	if verified {
		return nil
	}
	return errors.New("webhook signature verification failed")
}

// VerifyWebhookSignatureAt verifies raw webhook bytes at a supplied time,
// allowing deterministic replay checks and tests. secrets are standard padded
// Base64 strings.
func VerifyWebhookSignatureAt(rawBody []byte, eventID, timestamp, signature string, secrets map[string]string, now time.Time) error {
	verifier, err := NewWebhookVerifier(secrets)
	if err != nil {
		return err
	}
	headers := http.Header{}
	headers[WebhookIDHeader] = []string{eventID}
	headers[WebhookTimestampHeader] = []string{timestamp}
	headers[WebhookSignatureHeader] = []string{signature}
	return verifier.verifyAt(headers, rawBody, now)
}

func VerifyWebhookSignature(rawBody []byte, eventID, timestamp, signature string, secrets map[string]string) error {
	return VerifyWebhookSignatureAt(rawBody, eventID, timestamp, signature, secrets, time.Now())
}

func VerifyWebhook(rawBody []byte, eventID, timestamp, signature string, secrets map[string]string, now ...time.Time) bool {
	verificationTime := time.Now()
	if len(now) > 1 {
		return false
	}
	if len(now) == 1 {
		verificationTime = now[0]
	}
	return VerifyWebhookSignatureAt(rawBody, eventID, timestamp, signature, secrets, verificationTime) == nil
}

func VerifyWebhookRequestAt(headers http.Header, rawBody []byte, secrets map[string]string, now time.Time) error {
	verifier, err := NewWebhookVerifier(secrets)
	if err != nil {
		return err
	}
	return verifier.verifyAt(headers, rawBody, now)
}

func VerifyWebhookRequest(headers http.Header, rawBody []byte, secrets map[string]string) error {
	return VerifyWebhookRequestAt(headers, rawBody, secrets, time.Now())
}

func normalizeWebhookSubscription(value WebhookSubscription) WebhookSubscription {
	if value.WebhookID == "" {
		value.WebhookID = value.SubscriptionID
	}
	if value.WebhookID == "" {
		value.WebhookID = value.ID
	}
	if value.SubscriptionID == "" {
		value.SubscriptionID = value.WebhookID
	}
	if value.ID == "" {
		value.ID = value.WebhookID
	}
	return value
}

func normalizeWebhookDelivery(value WebhookDelivery) WebhookDelivery {
	if value.ID == "" {
		value.ID = value.DeliveryID
	}
	if value.DeliveryID == "" {
		value.DeliveryID = value.ID
	}
	if value.WebhookID == "" {
		value.WebhookID = value.SubscriptionID
	}
	if value.SubscriptionID == "" {
		value.SubscriptionID = value.WebhookID
	}
	return value
}

func normalizeWebhookList(result WebhookListResponse) WebhookListResponse {
	for i := range result.Items {
		result.Items[i] = normalizeWebhookSubscription(result.Items[i])
	}
	for i := range result.Webhooks {
		result.Webhooks[i] = normalizeWebhookSubscription(result.Webhooks[i])
	}
	for i := range result.Subscriptions {
		result.Subscriptions[i] = normalizeWebhookSubscription(result.Subscriptions[i])
	}
	if len(result.Items) == 0 {
		if len(result.Webhooks) != 0 {
			result.Items = result.Webhooks
		} else {
			result.Items = result.Subscriptions
		}
	}
	if len(result.Webhooks) == 0 {
		result.Webhooks = result.Items
	}
	if len(result.Subscriptions) == 0 {
		result.Subscriptions = result.Items
	}
	return result
}

func validateWebhookResourceID(id string) error {
	if strings.TrimSpace(id) == "" || strings.ContainsAny(id, "/?#") {
		return errors.New("webhook resource ID is invalid")
	}
	return nil
}
