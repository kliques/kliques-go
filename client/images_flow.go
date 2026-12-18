package client

import (
	"context"
	"errors"
)

type ImageCaller interface {
	ReserveImage(context.Context, string, JobRequirements, string, string) (JobPreparation, error)
	PrepareImages(context.Context, string, string, []ImageInput, JobPreparation, string) (PreparedImages, error)
}

// PreparedImages is the crypto-neutral handoff between protected preparation and transport.
type PreparedImages struct {
	Manifest ImageManifest         `json:"manifest"`
	Binding  ProtectedImageBinding `json:"binding"`
	Uploads  []AttachmentUpload    `json:"uploads"`
	Prompt   string                `json:"prompt"`
	Input    string                `json:"input"`
}

func (c *Client) submitImages(ctx context.Context, o PlaintextSubmission) (JobView, error) {
	adapter, e := c.requireCrypto()
	if e != nil {
		return JobView{}, e
	}
	image, ok := adapter.(interface {
		ReserveImage(context.Context, string, JobRequirements, string, string) (JobPreparation, error)
		PrepareImages(context.Context, string, string, []ImageInput, JobPreparation, string) (PreparedImages, error)
	})
	if !ok {
		return JobView{}, errors.New("Caller crypto does not implement image preparation")
	}
	if o.SubmissionID == "" {
		o.SubmissionID = NewUUID()
	}
	if !validUUID(o.SubmissionID) {
		return JobView{}, errors.New("invalid submission ID")
	}
	if o.ConversationHandle != "" && !validUUID(o.ConversationHandle) {
		return JobView{}, errors.New("invalid conversation handle")
	}
	if o.Instructions != nil || o.MaxOutputTokens != 0 && o.MaxOutputTokens != 2048 {
		return JobView{}, errors.New("schema-4 generation policy is configured at the Bridge")
	}
	o.Requirements.Operation = "image-chat"
	o.Requirements.Capabilities = []string{"textInput", "imageInput", "textOutput"}
	prep, e := image.ReserveImage(ctx, o.SubmissionID, o.Requirements, o.ConversationHandle, o.Content)
	if e != nil {
		return JobView{}, e
	}
	prepared, e := image.PrepareImages(ctx, o.SubmissionID, o.Content, o.Images, prep, o.Requirements.TargetBridgeID)
	if e != nil {
		return JobView{}, e
	}
	for _, upload := range prepared.Uploads {
		if _, e = c.StageAttachment(ctx, o.SubmissionID, upload); e != nil {
			return JobView{}, e
		}
	}
	sealed, e := adapter.EncryptSubmission(ctx, EncryptedSubmissionInput{SubmissionID: o.SubmissionID, ConversationHandle: o.ConversationHandle, CallerKeyID: adapter.Identity().CallerKeyID, Content: o.Content, MaxOutputTokens: 2048, Requirements: o.Requirements, ImageRoutingManifest: &prepared.Manifest, ProtectedImageBinding: &prepared.Binding})
	if e != nil {
		return JobView{}, e
	}
	job, e := c.Submit(ctx, SubmitOptions{Ciphertext: sealed.Envelope.Ciphertext, Requirements: o.Requirements, SubmissionID: o.SubmissionID, ConversationHandle: o.ConversationHandle, EnvelopeVersion: sealed.Envelope.Version, MaxTransportRetries: o.MaxTransportRetries, MaxRetryDuration: o.MaxRetryDuration})
	if e != nil {
		return JobView{}, e
	}
	if e = adapter.AcknowledgeSubmission(ctx, o.SubmissionID, job); e != nil {
		return JobView{}, e
	}
	return job, nil
}
