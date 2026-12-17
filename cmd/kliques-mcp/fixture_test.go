package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/kliques/kliques-go/client"
	"github.com/kliques/kliques-go/mcp"
)

func TestFixtureOperationsAreDeterministicAndCredentialFree(t *testing.T) {
	operations := fixtureOperations{}
	first, err := operations.Capabilities(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	second, err := operations.Capabilities(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(first, second) || len(first.Capabilities) != 0 {
		t.Fatalf("capabilities are not stable: first=%#v second=%#v", first, second)
	}
	job, err := operations.SubmitPlaintext(context.Background(), client.PlaintextSubmission{
		SubmissionID: fixtureAttemptID,
		Content:      "local fixture input",
		Requirements: client.JobRequirements{Operation: "chat"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if job.JobID != fixtureJobID || job.SubmissionID != fixtureAttemptID || job.State != client.JobQueued || job.UpdatedAt != fixtureUpdatedAt {
		t.Fatalf("unstable submission: %#v", job)
	}
	result, err := operations.GetDecryptedResult(context.Background(), fixtureJobID)
	if err != nil || result != fixtureResult {
		t.Fatalf("result=%q err=%v", result, err)
	}
}

func TestFixtureErrorsExposeOnlyStablePublicAPIProblem(t *testing.T) {
	operations := fixtureOperations{}
	_, err := operations.GetJob(context.Background(), "62345678-1234-4234-8234-123456789abc")
	var apiErr *client.APIError
	if !errors.As(err, &apiErr) || apiErr.Problem.Code != "job_not_found" || apiErr.Problem.Retry != client.RetryNone {
		t.Fatalf("unsafe fixture API error: %#v", err)
	}

	wire := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"kliques_get_job","arguments":{"job_id":"62345678-1234-4234-8234-123456789abc"}}}`,
		"",
	}, "\n")
	var output bytes.Buffer
	if err := mcp.RunStdio(operations, strings.NewReader(wire), &output); err != nil {
		t.Fatal(err)
	}
	var response struct {
		Result struct {
			IsError bool `json:"isError"`
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(output.Bytes()), &response); err != nil {
		t.Fatal(err)
	}
	if !response.Result.IsError || len(response.Result.Content) != 1 {
		t.Fatalf("unexpected response: %s", output.Bytes())
	}
	text := response.Result.Content[0].Text
	if !strings.Contains(text, `"code":"job_not_found"`) || !strings.Contains(text, `"retry":"none"`) || strings.Contains(text, apiErr.Problem.Detail) {
		t.Fatalf("unsafe public failure: %s", text)
	}
}

func TestFixtureRunsThroughStdioTransport(t *testing.T) {
	wire := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"kliques_get_result","arguments":{"job_id":"` + fixtureJobID + `"}}}` + "\n"
	var first, second bytes.Buffer
	if err := mcp.RunStdio(fixtureOperations{}, strings.NewReader(wire), &first); err != nil {
		t.Fatal(err)
	}
	if err := mcp.RunStdio(fixtureOperations{}, strings.NewReader(wire), &second); err != nil {
		t.Fatal(err)
	}
	if first.String() != second.String() || !bytes.Contains(first.Bytes(), []byte(fixtureResult)) {
		t.Fatalf("stdio fixture differs: first=%s second=%s", first.Bytes(), second.Bytes())
	}
}
