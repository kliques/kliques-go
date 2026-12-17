package client

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func testClient(t *testing.T, handler http.Handler) (*Client, *httptest.Server) {
	t.Helper()
	server := httptest.NewServer(handler)
	c, err := New(Options{BaseURL: server.URL, APIKey: "test-key", DefaultTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return c, server
}
func TestSubmitRetriesSameImmutableBodyWithOneIdempotencyKey(t *testing.T) {
	var calls atomic.Int32
	var firstID, firstBody string
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		raw, _ := json.Marshal(body)
		id := r.Header.Get("Idempotency-Key")
		if calls.Add(1) == 1 {
			firstID = id
			firstBody = string(raw)
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			_ = conn.Close()
			return
		}
		if id != firstID || string(raw) != firstBody {
			t.Errorf("retry changed submission: %s %s", id, raw)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"job_id":"12345678-1234-1234-1234-000000000010","submission_id":"` + id + `","state":"accepted","result_available":false,"updated_at":"2026-01-01T00:00:00Z","poll_after_milliseconds":0}`))
	})
	c, server := testClient(t, handler)
	defer server.Close()
	id := NewUUID()
	job, err := c.Submit(context.Background(), SubmitOptions{Ciphertext: "YWJj", EnvelopeVersion: SchemaVersion, Requirements: JobRequirements{Operation: "chat"}, SubmissionID: id, MaxTransportRetries: 1, MaxRetryDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if job.SubmissionID != id || calls.Load() != 2 {
		t.Fatalf("%+v calls=%d", job, calls.Load())
	}
}
func TestSubmitStopsOnAPIError(t *testing.T) {
	var calls atomic.Int32
	serverHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(409)
		_, _ = w.Write([]byte(`{"type":"about:blank","title":"duplicate","status":409,"detail":"different intent","code":"duplicate","trace_id":"trace","retry":"new_logical_attempt","troubleshooting":["Review the submission ID."]}`))
	})
	c, server := testClient(t, serverHandler)
	defer server.Close()
	_, err := c.Submit(context.Background(), SubmitOptions{Ciphertext: "YWJj", EnvelopeVersion: SchemaVersion, Requirements: JobRequirements{Operation: "chat"}, MaxTransportRetries: 4, MaxRetryDuration: time.Second})
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.Problem.Code != "duplicate" || calls.Load() != 1 {
		t.Fatalf("%v calls=%d", err, calls.Load())
	}
	if len(apiErr.Problem.Troubleshooting) != 1 || apiErr.Problem.Troubleshooting[0] != "Review the submission ID." {
		t.Fatalf("unexpected troubleshooting guidance: %v", apiErr.Problem.Troubleshooting)
	}
}
func TestSubmitHonorsCancellation(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		select {
		case <-r.Context().Done():
		case <-release:
		}
	})
	c, server := testClient(t, handler)
	defer func() { close(release); server.Close() }()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := c.Submit(ctx, SubmitOptions{Ciphertext: "YWJj", EnvelopeVersion: SchemaVersion, Requirements: JobRequirements{Operation: "chat"}, MaxTransportRetries: 1, MaxRetryDuration: time.Second})
		done <- err
	}()
	<-started
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("cancellation did not stop submission")
	}
}
func TestWaitBoundsPollingAndCancellation(t *testing.T) {
	var calls atomic.Int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		time.Sleep(10 * time.Millisecond)
		_, _ = w.Write([]byte(`{"job_id":"12345678-1234-1234-1234-000000000010","submission_id":"12345678-1234-1234-1234-000000000011","state":"running","result_available":false,"updated_at":"2026-01-01T00:00:00Z","poll_after_milliseconds":500}`))
	})
	c, server := testClient(t, handler)
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	_, err := c.WaitForResult(ctx, "12345678-1234-1234-1234-000000000010", WaitOptions{Timeout: time.Second, MaximumPollDelay: 20 * time.Millisecond})
	if err == nil {
		t.Fatal("expected timeout")
	}
	if calls.Load() < 2 {
		t.Fatalf("expected polling, calls=%d", calls.Load())
	}
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.Problem.Code != "observation_timeout" {
		t.Fatalf("%v", err)
	}
}
func TestRejectsSchemaDowngrade(t *testing.T) {
	c, server := testClient(t, http.NotFoundHandler())
	defer server.Close()
	_, err := c.Submit(context.Background(), SubmitOptions{Ciphertext: "x", EnvelopeVersion: "3.0", Requirements: JobRequirements{Operation: "chat"}})
	if err == nil {
		t.Fatal("downgrade accepted")
	}
}

func TestRejectsUnsafeBaseURLs(t *testing.T) {
	for _, raw := range []string{
		"ftp://example.test", "https://user:pass@example.test", "https://example.test?token=x",
		"https://example.test#fragment", "/relative",
	} {
		if _, err := New(Options{BaseURL: raw, APIKey: "key"}); err == nil {
			t.Fatalf("accepted unsafe base URL %q", raw)
		}
	}
}

func TestInjectedHTTPClientIsClonedAndRedirectsAreErrors(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/elsewhere", http.StatusFound) }))
	defer server.Close()
	original := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return nil }}
	client, err := New(Options{BaseURL: server.URL, APIKey: "key", HTTPClient: original})
	if err != nil {
		t.Fatal(err)
	}
	if client.httpClient == original {
		t.Fatal("injected HTTP client was not cloned")
	}
	_, err = client.Capabilities(context.Background())
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.Problem.Status != http.StatusFound {
		t.Fatalf("redirect was not surfaced: %v", err)
	}
	if original.CheckRedirect == nil {
		t.Fatal("original redirect policy changed")
	}
}

func TestRejectsInvalidJobUUIDsBeforeNetwork(t *testing.T) {
	called := atomic.Bool{}
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called.Store(true) }))
	defer server.Close()
	client, _ := New(Options{BaseURL: server.URL, APIKey: "key"})
	for _, call := range []func() error{
		func() error { _, err := client.GetJob(context.Background(), "bad"); return err },
		func() error { _, err := client.GetResult(context.Background(), "bad"); return err },
		func() error { _, err := client.Cancel(context.Background(), "bad"); return err },
		func() error {
			_, err := client.PrepareSubmission(context.Background(), JobPreparationRequest{SubmissionID: "bad"})
			return err
		},
	} {
		if err := call(); err == nil {
			t.Fatal("invalid UUID accepted")
		}
	}
	if called.Load() {
		t.Fatal("network request issued for invalid UUID")
	}
}

func TestResponseIDsMustMatchRequests(t *testing.T) {
	jobA := "12345678-1234-1234-1234-000000000010"
	jobB := "12345678-1234-1234-1234-000000000099"
	submission := "12345678-1234-1234-1234-000000000020"
	otherSubmission := "12345678-1234-1234-1234-000000000021"
	conversation := "12345678-1234-1234-1234-000000000030"
	preparation := `{"schema_version":"4.0","deployment_id":"deployment","account_id":"account","conversation_id":"` + conversation + `","preparation_id":"` + otherSubmission + `","prompt_message_id":"prompt","completion_message_id":"completion","prompt_sequence":1,"completion_sequence":2,"expected_prior_head":"head","bridge_id":"bridge","signed_record":"record","signed_record_signature":"signature"}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/external/v1/jobs":
			_, _ = w.Write([]byte(`{"job_id":"` + jobA + `","submission_id":"` + otherSubmission + `","conversation_handle":"` + conversation + `","state":"accepted","result_available":false,"updated_at":"2026-01-01T00:00:00Z","poll_after_milliseconds":0}`))
		case r.URL.Path == "/external/v1/jobs/preparations":
			_, _ = w.Write([]byte(preparation))
		case r.URL.Path == "/external/v1/jobs/"+jobA:
			_, _ = w.Write([]byte(`{"job_id":"` + jobB + `","submission_id":"` + submission + `","state":"running","result_available":false,"updated_at":"2026-01-01T00:00:00Z","poll_after_milliseconds":0}`))
		case r.URL.Path == "/external/v1/jobs/"+jobA+"/cancel":
			_, _ = w.Write([]byte(`{"job_id":"` + jobB + `","submission_id":"` + submission + `","state":"cancelled","result_available":false,"updated_at":"2026-01-01T00:00:00Z","poll_after_milliseconds":0}`))
		case r.URL.Path == "/external/v1/jobs/"+jobA+"/result":
			_, _ = w.Write([]byte(`{"job_id":"` + jobB + `","envelope":{"version":"4.0","ciphertext":"abc","ciphertext_sha256":"abc"}}`))
		}
	}))
	defer server.Close()
	client, _ := New(Options{BaseURL: server.URL, APIKey: "key"})
	if _, err := client.Submit(context.Background(), SubmitOptions{Ciphertext: "abc", EnvelopeVersion: SchemaVersion, SubmissionID: submission, ConversationHandle: conversation, Requirements: JobRequirements{Operation: "chat"}}); err == nil {
		t.Fatal("mismatched submit accepted")
	}
	if _, err := client.PrepareSubmission(context.Background(), JobPreparationRequest{SubmissionID: submission, ConversationHandle: conversation}); err == nil {
		t.Fatal("mismatched preparation accepted")
	}
	if _, err := client.GetJob(context.Background(), jobA); err == nil {
		t.Fatal("mismatched get accepted")
	}
	if _, err := client.Cancel(context.Background(), jobA); err == nil {
		t.Fatal("mismatched cancel accepted")
	}
	if _, err := client.GetResult(context.Background(), jobA); err == nil {
		t.Fatal("mismatched result accepted")
	}
}

func TestSubmitWithConversationRequiresExactHandle(t *testing.T) {
	submission := "12345678-1234-1234-1234-000000000020"
	conversation := "12345678-1234-1234-1234-000000000030"
	for _, responseHandle := range []string{"", "12345678-1234-1234-1234-000000000031"} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			field := ""
			if responseHandle != "" {
				field = `,"conversation_handle":"` + responseHandle + `"`
			}
			_, _ = w.Write([]byte(`{"job_id":"12345678-1234-1234-1234-000000000010","submission_id":"` + submission + `"` + field + `,"state":"accepted","result_available":false,"updated_at":"2026-01-01T00:00:00Z","poll_after_milliseconds":0}`))
		}))
		client, _ := New(Options{BaseURL: server.URL, APIKey: "key"})
		if _, err := client.Submit(context.Background(), SubmitOptions{Ciphertext: "abc", EnvelopeVersion: SchemaVersion, SubmissionID: submission, ConversationHandle: conversation, Requirements: JobRequirements{Operation: "chat"}}); err == nil {
			server.Close()
			t.Fatal("missing or mismatched conversation handle accepted")
		}
		server.Close()
	}
}

func TestMalformedCapabilitiesAndJobResponses(t *testing.T) {
	jobID := "12345678-1234-1234-1234-000000000010"
	mode := "schema"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		switch mode {
		case "schema":
			_, _ = w.Write([]byte(`{"schema_version":"4.0","capabilities":[]}`))
		case "missing-bool":
			_, _ = w.Write([]byte(`{"job_id":"` + jobID + `","submission_id":"12345678-1234-1234-1234-000000000020","state":"running","updated_at":"2026-01-01T00:00:00Z","poll_after_milliseconds":0}`))
		case "wrong-bool":
			_, _ = w.Write([]byte(`{"job_id":"` + jobID + `","submission_id":"12345678-1234-1234-1234-000000000020","state":"running","result_available":"false","updated_at":"2026-01-01T00:00:00Z","poll_after_milliseconds":0}`))
		case "bad-time":
			_, _ = w.Write([]byte(`{"job_id":"` + jobID + `","submission_id":"12345678-1234-1234-1234-000000000020","state":"running","result_available":false,"updated_at":"yesterday","poll_after_milliseconds":0}`))
		}
	}))
	defer server.Close()
	client, _ := New(Options{BaseURL: server.URL, APIKey: "key"})
	if _, err := client.Capabilities(context.Background()); err == nil {
		t.Fatal("non-1.0 capability schema accepted")
	}
	for _, testCase := range []string{"missing-bool", "wrong-bool", "bad-time"} {
		mode = testCase
		if _, err := client.GetJob(context.Background(), jobID); err == nil {
			t.Fatalf("malformed response %s accepted", testCase)
		}
	}
}
