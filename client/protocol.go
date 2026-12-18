// Package client provides a context-aware client for the Kliques external API.
package client

import (
	"context"
	"time"
)

const SchemaVersion = "4.0"

type RetryGuidance string

const (
	RetryNone               RetryGuidance = "none"
	RetrySameRequest        RetryGuidance = "same_request"
	RetryNewLogicalAttempt  RetryGuidance = "new_logical_attempt"
	RetryCheckStatus        RetryGuidance = "check_status"
	RetryOperatorResolution RetryGuidance = "operator_resolution"
)

type JobState string

const (
	JobAccepted              JobState = "accepted"
	JobQueued                JobState = "queued"
	JobClaimed               JobState = "claimed"
	JobRunning               JobState = "running"
	JobCompleted             JobState = "completed"
	JobFailed                JobState = "failed"
	JobCancelled             JobState = "cancelled"
	JobResultDeliveryPending JobState = "result-delivery-pending"
	JobUncertain             JobState = "uncertain"
	JobBlocked               JobState = "blocked"
)

type Capability struct {
	Operation             string   `json:"operation"`
	InputModalities       []string `json:"input_modalities"`
	OutputModalities      []string `json:"output_modalities"`
	BridgeID              string   `json:"bridge_id"`
	WorkerID              string   `json:"worker_id"`
	RuntimeInstanceID     string   `json:"runtime_instance_id"`
	Model                 string   `json:"model"`
	DecryptionPublic      string   `json:"decryption_public"`
	DecryptionKeyID       string   `json:"decryption_key_id"`
	AuthenticationPublic  string   `json:"authentication_public"`
	AuthenticationKeyID   string   `json:"authentication_key_id"`
	JobProtocolVersion    string   `json:"job_protocol_version,omitempty"`
	SignedRecord          string   `json:"signed_record,omitempty"`
	SignedRecordSignature string   `json:"signed_record_signature,omitempty"`
}

type CapabilitiesResponse struct {
	SchemaVersion string       `json:"schema_version"`
	Capabilities  []Capability `json:"capabilities"`
}

type EncryptedEnvelope struct {
	Version          string `json:"version"`
	Ciphertext       string `json:"ciphertext"`
	CiphertextSHA256 string `json:"ciphertext_sha256"`
}

type JobRequirements struct {
	Operation      string   `json:"operation"`
	TargetBridgeID string   `json:"target_bridge_id,omitempty"`
	Capabilities   []string `json:"capabilities,omitempty"`
}

type SubmitJobRequest struct {
	SubmissionID       string            `json:"submission_id"`
	ConversationHandle string            `json:"conversation_handle,omitempty"`
	Envelope           EncryptedEnvelope `json:"envelope"`
	Requirements       JobRequirements   `json:"requirements"`
	CiphertextBytes    int               `json:"ciphertext_bytes"`
}

type JobView struct {
	JobID                 string    `json:"job_id"`
	SubmissionID          string    `json:"submission_id"`
	ConversationHandle    string    `json:"conversation_handle,omitempty"`
	State                 JobState  `json:"state"`
	ResultAvailable       bool      `json:"result_available"`
	UpdatedAt             time.Time `json:"updated_at"`
	PollAfterMilliseconds int       `json:"poll_after_milliseconds"`
}

type EncryptedResult struct {
	JobID    string            `json:"job_id"`
	ResultID string            `json:"result_id,omitempty"`
	Envelope EncryptedEnvelope `json:"envelope"`
}

type Problem struct {
	Type            string        `json:"type"`
	Title           string        `json:"title"`
	Status          int           `json:"status"`
	Detail          string        `json:"detail"`
	Code            string        `json:"code"`
	TraceID         string        `json:"trace_id"`
	Retry           RetryGuidance `json:"retry"`
	Troubleshooting []string      `json:"troubleshooting,omitempty"`
}

func (p Problem) Error() string { return p.Detail }

type APIError struct{ Problem Problem }

func (e *APIError) Error() string {
	if e.Problem.Detail != "" {
		return e.Problem.Detail
	}
	return e.Problem.Title
}
func (e *APIError) Unwrap() error { return nil }

type CallerIdentity struct {
	CallerKeyID          string `json:"caller_key_id"`
	AuthenticationPublic string `json:"authentication_public"`
	Name                 string `json:"name"`
	Description          string `json:"description"`
	CallerKind           string `json:"caller_kind,omitempty"`
}

type JobPreparationCallerIdentity struct {
	CallerKeyID          string `json:"caller_key_id"`
	AuthenticationPublic string `json:"authentication_public"`
}

type JobPreparationRequest struct {
	SubmissionID         string                        `json:"submission_id"`
	ConversationHandle   string                        `json:"conversation_handle,omitempty"`
	CallerIdentity       *JobPreparationCallerIdentity `json:"caller_identity,omitempty"`
	ContentKeyID         string                        `json:"content_key_id"`
	ContentPublicKey     string                        `json:"content_public_key"`
	Requirements         JobRequirements               `json:"requirements"`
	ImageRoutingManifest *ImageManifest                `json:"image_routing_manifest,omitempty"`
}

type JobPreparation struct {
	SchemaVersion         string                 `json:"schema_version"`
	DeploymentID          string                 `json:"deployment_id"`
	AccountID             string                 `json:"account_id"`
	ConversationID        string                 `json:"conversation_id"`
	PreparationID         string                 `json:"preparation_id"`
	PromptMessageID       string                 `json:"prompt_message_id"`
	CompletionMessageID   string                 `json:"completion_message_id"`
	PromptSequence        int                    `json:"prompt_sequence"`
	CompletionSequence    int                    `json:"completion_sequence"`
	ExpectedPriorHead     string                 `json:"expected_prior_head"`
	BridgeID              string                 `json:"bridge_id"`
	SignedRecord          string                 `json:"signed_record"`
	SignedRecordSignature string                 `json:"signed_record_signature"`
	Recipients            []PreparationRecipient `json:"recipients,omitempty"`
}

type EncryptedSubmissionInput struct {
	SubmissionID          string
	ConversationHandle    string
	CallerKeyID           string
	Content               string
	Instructions          *string
	MaxOutputTokens       int
	Requirements          JobRequirements
	ImageRoutingManifest  *ImageManifest
	ProtectedImageBinding *ProtectedImageBinding
	ImageRecipients       []string
}

type EncryptedSubmissionOutput struct{ Envelope EncryptedEnvelope }

type CallerCrypto interface {
	Identity() CallerIdentity
	GenerationPolicy() string
	EncryptSubmission(context.Context, EncryptedSubmissionInput) (EncryptedSubmissionOutput, error)
	AcknowledgeSubmission(context.Context, string, JobView) error
	DecryptResult(context.Context, EncryptedResult) (string, error)
}

type ProtectedStore interface {
	Get(context.Context, string) (string, bool, error)
	Set(context.Context, string, string) error
	Delete(context.Context, string) error
}

// CompareAndSet is an optional protected-store capability used to settle
// concurrent conversation results without regressing authenticated state.
type CompareAndSetStore interface {
	ProtectedStore
	CompareAndSet(context.Context, string, *string, string) (bool, error)
}

type SubmitOptions struct {
	Ciphertext          string
	Requirements        JobRequirements
	SubmissionID        string
	ConversationHandle  string
	EnvelopeVersion     string
	MaxTransportRetries int
	MaxRetryDuration    time.Duration
}

type PlaintextSubmission struct {
	Images              []ImageInput
	Content             string
	Requirements        JobRequirements
	SubmissionID        string
	ConversationHandle  string
	Instructions        *string
	MaxOutputTokens     int
	MaxTransportRetries int
	MaxRetryDuration    time.Duration
}

type WaitOptions struct{ Timeout, MaximumPollDelay time.Duration }
