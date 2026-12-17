package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kliques/kliques-go/client"
)

const (
	jobID              = "22345678-1234-4234-8234-123456789abc"
	attemptID          = "12345678-1234-4234-8234-123456789abc"
	conversationHandle = "32345678-1234-4234-8234-123456789abc"
)

type fakeOperations struct {
	capabilities func(context.Context) (client.CapabilitiesResponse, error)
	submit       func(context.Context, client.PlaintextSubmission) (client.JobView, error)
	getJob       func(context.Context, string) (client.JobView, error)
	getResult    func(context.Context, string) (string, error)
	cancel       func(context.Context, string) (client.JobView, error)
}

func (f fakeOperations) Capabilities(ctx context.Context) (client.CapabilitiesResponse, error) {
	if f.capabilities != nil {
		return f.capabilities(ctx)
	}
	return client.CapabilitiesResponse{SchemaVersion: "1.0", Capabilities: []client.Capability{}}, nil
}
func (f fakeOperations) SubmitPlaintext(ctx context.Context, value client.PlaintextSubmission) (client.JobView, error) {
	if f.submit != nil {
		return f.submit(ctx, value)
	}
	return testJob(client.JobQueued), nil
}
func (f fakeOperations) GetJob(ctx context.Context, id string) (client.JobView, error) {
	if f.getJob != nil {
		return f.getJob(ctx, id)
	}
	return testJob(client.JobCompleted), nil
}
func (f fakeOperations) GetDecryptedResult(ctx context.Context, id string) (string, error) {
	if f.getResult != nil {
		return f.getResult(ctx, id)
	}
	return "output", nil
}
func (f fakeOperations) Cancel(ctx context.Context, id string) (client.JobView, error) {
	if f.cancel != nil {
		return f.cancel(ctx, id)
	}
	return testJob(client.JobCancelled), nil
}

func testJob(state client.JobState) client.JobView {
	return client.JobView{JobID: jobID, SubmissionID: attemptID, State: state, ResultAvailable: state == client.JobCompleted, UpdatedAt: time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC), PollAfterMilliseconds: 1}
}

func TestDispatchClassifiesJSONRPCAndExposesExactlyFiveTools(t *testing.T) {
	adapter := NewAdapter(fakeOperations{})
	listed := responseMap(t, adapter.Handle(map[string]any{"jsonrpc": "2.0", "id": "request-id", "method": "tools/list"}))
	if listed["id"] != "request-id" {
		t.Fatalf("id = %#v", listed["id"])
	}
	listedTools := listed["result"].(map[string]any)["tools"].([]any)
	if len(listedTools) != 5 {
		t.Fatalf("tool count = %d", len(listedTools))
	}
	assertRPCCode(t, adapter.Handle(map[string]any{"jsonrpc": "2.0", "id": 0, "method": "nope"}), -32601)
	assertRPCCode(t, adapter.Handle(map[string]any{"jsonrpc": "1.0", "id": 7, "method": "tools/list"}), -32600)
	assertRPCCode(t, adapter.Handle(map[string]any{"jsonrpc": "2.0", "id": map[string]any{}, "method": "tools/list"}), -32600)
	assertRPCCode(t, adapter.Handle(nil), -32600)
	if response := adapter.Handle(map[string]any{"jsonrpc": "2.0", "method": false}); response != nil {
		t.Fatalf("notification response = %#v", response)
	}
	assertRPCCode(t, adapter.Handle(map[string]any{"jsonrpc": "2.0", "id": "bad", "method": "tools/call", "params": map[string]any{"name": 7}}), -32602)

	omitted := responseMap(t, adapter.Handle(map[string]any{"jsonrpc": "2.0", "id": "ok", "method": "tools/call", "params": map[string]any{"name": "kliques_capabilities"}}))
	if _, failed := omitted["result"].(map[string]any)["isError"]; failed {
		t.Fatalf("omitted arguments failed: %#v", omitted)
	}
}

func TestToolErrorsAreStableAndDoNotExposeSecrets(t *testing.T) {
	secret := "synthetic-secret-do-not-forward"
	adapter := NewAdapter(fakeOperations{getResult: func(context.Context, string) (string, error) {
		return "", errors.New("authorization: " + secret)
	}})
	failure := toolFailure(t, adapter, "kliques_get_result", map[string]any{"job_id": jobID})
	if failure["code"] != "kliques_operation_failed" || strings.Contains(fmt.Sprint(failure), secret) {
		t.Fatalf("unsafe failure: %#v", failure)
	}

	apiErr := &client.APIError{Problem: client.Problem{Code: "submission_timeout", Retry: client.RetryCheckStatus, Detail: secret}}
	adapter = NewAdapter(fakeOperations{getJob: func(context.Context, string) (client.JobView, error) { return client.JobView{}, apiErr }})
	failure = toolFailure(t, adapter, "kliques_get_job", map[string]any{"job_id": jobID})
	if failure["code"] != "submission_timeout" || failure["retry"] != "check_status" || strings.Contains(fmt.Sprint(failure), secret) {
		t.Fatalf("unsafe API failure: %#v", failure)
	}
}

func TestAttemptMappingsEvictDeterministicallyAndDetectChangedIntent(t *testing.T) {
	var submissions atomic.Int32
	adapter := NewAdapter(fakeOperations{submit: func(_ context.Context, submission client.PlaintextSubmission) (client.JobView, error) {
		submissions.Add(1)
		job := testJob(client.JobQueued)
		job.SubmissionID = submission.SubmissionID
		return job, nil
	}})
	first := attemptFor(0)
	for index := 0; index <= MaxAttempts; index++ {
		tool(t, adapter, "kliques_submit_job", map[string]any{
			"attempt_id": attemptFor(index), "content": fmt.Sprintf("intent-%d", index),
			"requirements": map[string]any{"operation": "chat"},
		})
	}
	if failure := toolFailure(t, adapter, "kliques_get_job", map[string]any{"attempt_id": first}); failure["code"] != "job_id_unavailable" {
		t.Fatalf("evicted failure = %#v", failure)
	}

	adapter = NewAdapter(fakeOperations{})
	original := map[string]any{"attempt_id": attemptID, "content": "original", "requirements": map[string]any{"operation": "chat"}}
	tool(t, adapter, "kliques_submit_job", original)
	conflict := toolFailure(t, adapter, "kliques_submit_job", map[string]any{"attempt_id": attemptID, "content": "changed", "requirements": map[string]any{"operation": "chat"}})
	if conflict["code"] != "idempotency_conflict" {
		t.Fatalf("conflict = %#v", conflict)
	}
}

func TestToolsValidateBoundsAndDelegateWithoutCredentials(t *testing.T) {
	var mu sync.Mutex
	var calls []any
	adapter := NewAdapter(fakeOperations{
		submit: func(_ context.Context, value client.PlaintextSubmission) (client.JobView, error) {
			mu.Lock()
			calls = append(calls, value)
			mu.Unlock()
			return testJob(client.JobQueued), nil
		},
		getResult: func(_ context.Context, id string) (string, error) {
			mu.Lock()
			calls = append(calls, []string{"result", id})
			mu.Unlock()
			return "authorized output", nil
		},
	})
	submitted := tool(t, adapter, "kliques_submit_job", map[string]any{
		"attempt_id": attemptID, "content": "secret customer prompt", "conversation_handle": conversationHandle,
		"requirements": map[string]any{"operation": "chat"},
	})
	if submitted["job_id"] != jobID {
		t.Fatalf("submission = %#v", submitted)
	}
	mu.Lock()
	first := calls[0].(client.PlaintextSubmission)
	mu.Unlock()
	if first.SubmissionID != attemptID || first.ConversationHandle != conversationHandle || first.Content != "secret customer prompt" {
		t.Fatalf("submission = %#v", first)
	}
	result := tool(t, adapter, "kliques_get_result", map[string]any{"job_id": jobID})
	if result["output"] != "authorized output" {
		t.Fatalf("result = %#v", result)
	}
	mu.Lock()
	defer mu.Unlock()
	if strings.Contains(fmt.Sprint(calls), "api_key") || strings.Contains(fmt.Sprint(calls), "credentials") {
		t.Fatalf("credentials in delegated call: %#v", calls)
	}

	over := responseMap(t, adapter.Handle(map[string]any{"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": map[string]any{
		"name": "kliques_submit_job", "arguments": map[string]any{"attempt_id": attemptID, "content": strings.Repeat("x", MaxPromptBytes+1), "requirements": map[string]any{"operation": "chat"}},
	}}))
	if code(t, over) != -32602 {
		t.Fatalf("oversized prompt = %#v", over)
	}
}

func TestStdioHandlesUnicodeNotificationsMalformedFramesAndBounds(t *testing.T) {
	content := "café 漢字 🚀"
	var received []string
	var mu sync.Mutex
	operations := fakeOperations{submit: func(_ context.Context, value client.PlaintextSubmission) (client.JobView, error) {
		mu.Lock()
		received = append(received, value.Content)
		mu.Unlock()
		return testJob(client.JobQueued), nil
	}}
	request, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": map[string]any{
		"name": "kliques_submit_job", "arguments": map[string]any{"attempt_id": attemptID, "content": content, "requirements": map[string]any{"operation": "chat"}},
	}})
	wire := append(append([]byte("{broken\n"), request...), '\n')
	wire = append(wire, []byte("{\"jsonrpc\":\"2.0\",\"method\":\"unknown\"}\n")...)
	var output bytes.Buffer
	if err := RunStdio(operations, &chunkedReader{data: wire, size: 1}, &output); err != nil {
		t.Fatal(err)
	}
	responses := decodeLines(t, output.Bytes())
	if len(responses) != 2 || code(t, responses[0]) != -32700 || responses[1]["id"].(float64) != 8 {
		t.Fatalf("responses = %#v", responses)
	}
	mu.Lock()
	if len(received) != 1 || received[0] != content {
		t.Fatalf("received = %#v", received)
	}
	mu.Unlock()

	output.Reset()
	if err := RunStdio(fakeOperations{}, strings.NewReader(strings.Repeat("x", MaxFrameBytes+1)), &output); err != nil {
		t.Fatal(err)
	}
	responses = decodeLines(t, output.Bytes())
	if len(responses) != 1 || code(t, responses[0]) != -32600 {
		t.Fatalf("oversized frame = %#v", responses)
	}
}

func TestRunStdioBootstrapInitializesOperations(t *testing.T) {
	var called atomic.Bool
	var output bytes.Buffer
	err := RunStdioBootstrap(context.Background(), func(context.Context) (Operations, error) {
		called.Store(true)
		return fakeOperations{}, nil
	}, strings.NewReader("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}\n"), &output)
	if err != nil || !called.Load() || !bytes.Contains(output.Bytes(), []byte(`"kliques_capabilities"`)) {
		t.Fatalf("called=%v err=%v output=%s", called.Load(), err, output.Bytes())
	}
}

func TestConcurrentDuplicateAttemptSubmitsOnce(t *testing.T) {
	var started atomic.Bool
	var calls atomic.Int32
	release := make(chan struct{})
	adapter := NewAdapter(fakeOperations{submit: func(context.Context, client.PlaintextSubmission) (client.JobView, error) {
		calls.Add(1)
		started.Store(true)
		<-release
		return testJob(client.JobQueued), nil
	}})
	request := func() any {
		return adapter.Handle(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{
			"name": "kliques_submit_job", "arguments": map[string]any{"attempt_id": attemptID, "content": "one", "requirements": map[string]any{"operation": "chat"}},
		}})
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); request() }()
	for !started.Load() {
		time.Sleep(time.Millisecond)
	}
	go func() { defer wg.Done(); request() }()
	close(release)
	wg.Wait()
	if calls.Load() != 1 {
		t.Fatalf("submissions = %d", calls.Load())
	}
}

func tool(t *testing.T, adapter *KliquesMcpAdapter, name string, args map[string]any) map[string]any {
	t.Helper()
	response := responseMap(t, adapter.Handle(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": name, "arguments": args}}))
	result := response["result"].(map[string]any)
	if result["isError"] == true {
		t.Fatalf("tool failed: %#v", result)
	}
	text := result["content"].([]any)[0].(map[string]any)["text"].(string)
	var value map[string]any
	if err := json.Unmarshal([]byte(text), &value); err != nil {
		t.Fatal(err)
	}
	return value
}

func toolFailure(t *testing.T, adapter *KliquesMcpAdapter, name string, args map[string]any) map[string]any {
	t.Helper()
	response := responseMap(t, adapter.Handle(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": name, "arguments": args}}))
	result := response["result"].(map[string]any)
	if result["isError"] != true {
		t.Fatalf("expected tool failure: %#v", result)
	}
	text := result["content"].([]any)[0].(map[string]any)["text"].(string)
	var value map[string]any
	if err := json.Unmarshal([]byte(text), &value); err != nil {
		t.Fatal(err)
	}
	return value
}

func responseMap(t *testing.T, value any) map[string]any {
	t.Helper()
	response, ok := value.(map[string]any)
	if !ok {
		t.Fatalf("response type = %T", value)
	}
	return response
}

func assertRPCCode(t *testing.T, value any, want int) {
	t.Helper()
	response := responseMap(t, value)
	if got := code(t, response); got != want {
		t.Fatalf("RPC code = %d, want %d (%#v)", got, want, response)
	}
}

func code(t *testing.T, response map[string]any) int {
	t.Helper()
	got, ok := response["error"].(map[string]any)["code"]
	if !ok {
		t.Fatalf("missing error code: %#v", response)
	}
	switch value := got.(type) {
	case int:
		return value
	case float64:
		return int(value)
	default:
		t.Fatalf("error code type = %T", got)
		return 0
	}
}

func decodeLines(t *testing.T, data []byte) []map[string]any {
	t.Helper()
	var values []map[string]any
	for _, line := range bytes.Split(bytes.TrimSpace(data), []byte("\n")) {
		var value map[string]any
		if err := json.Unmarshal(line, &value); err != nil {
			t.Fatal(err)
		}
		values = append(values, value)
	}
	return values
}

func attemptFor(index int) string { return fmt.Sprintf("00000000-0000-4000-8000-%012x", index) }

type chunkedReader struct {
	data []byte
	size int
}

func (r *chunkedReader) Read(p []byte) (int, error) {
	if len(r.data) == 0 {
		return 0, io.EOF
	}
	size := min(len(p), r.size, len(r.data))
	copy(p, r.data[:size])
	r.data = r.data[size:]
	return size, nil
}
