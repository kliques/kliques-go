package main

import (
	"context"
	"time"

	"github.com/kliques/kliques-go/client"
)

const (
	fixtureJobID       = "22345678-1234-4234-8234-123456789abc"
	fixtureAttemptID   = "12345678-1234-4234-8234-123456789abc"
	fixtureBridgeID    = "32345678-1234-4234-8234-123456789abc"
	fixtureWorkerID    = "42345678-1234-4234-8234-123456789abc"
	fixtureRuntimeID   = "52345678-1234-4234-8234-123456789abc"
	fixtureResult    = "fixture output"
)

var fixtureUpdatedAt = time.Date(2026, time.December, 12, 0, 0, 0, 0, time.UTC)

type fixtureOperations struct{}

func (fixtureOperations) Capabilities(context.Context) (client.CapabilitiesResponse, error) {
	return client.CapabilitiesResponse{
		SchemaVersion: "1.0",
		Capabilities: []client.Capability{},
	}, nil
}

func (fixtureOperations) SubmitPlaintext(_ context.Context, submission client.PlaintextSubmission) (client.JobView, error) {
	if submission.Requirements.Operation != "chat" {
		return client.JobView{}, fixtureAPIError(
			400,
			"unsupported_operation",
			"The fixture only supports the chat operation.",
			client.RetryNewLogicalAttempt,
		)
	}
	return fixtureJob(client.JobQueued, submission.SubmissionID, submission.ConversationHandle, false), nil
}

func (fixtureOperations) GetJob(_ context.Context, id string) (client.JobView, error) {
	if id != fixtureJobID {
		return client.JobView{}, fixtureNotFound()
	}
	return fixtureJob(client.JobCompleted, fixtureAttemptID, "", true), nil
}

func (fixtureOperations) GetDecryptedResult(_ context.Context, id string) (string, error) {
	if id != fixtureJobID {
		return "", fixtureNotFound()
	}
	return fixtureResult, nil
}

func (fixtureOperations) Cancel(_ context.Context, id string) (client.JobView, error) {
	if id != fixtureJobID {
		return client.JobView{}, fixtureNotFound()
	}
	return fixtureJob(client.JobCancelled, fixtureAttemptID, "", false), nil
}

func fixtureJob(state client.JobState, submissionID, conversationHandle string, resultAvailable bool) client.JobView {
	return client.JobView{
		JobID:                 fixtureJobID,
		SubmissionID:          submissionID,
		ConversationHandle:    conversationHandle,
		State:                 state,
		ResultAvailable:       resultAvailable,
		UpdatedAt:             fixtureUpdatedAt,
		PollAfterMilliseconds: 1,
	}
}

func fixtureNotFound() error {
	return fixtureAPIError(404, "job_not_found", "The fixture job was not found.", client.RetryNone)
}

func fixtureAPIError(status int, code, detail string, retry client.RetryGuidance) error {
	return &client.APIError{Problem: client.Problem{
		Type:   "about:blank",
		Title:  "MCP fixture error",
		Status: status,
		Detail: detail,
		Code:   code,
		Retry:  retry,
	}}
}
