package client

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type Options struct {
	BaseURL        string
	APIKey         string
	Crypto         CallerCrypto
	HTTPClient     *http.Client
	DefaultTimeout time.Duration
}

type Client struct {
	baseURL        *url.URL
	apiKey         string
	crypto         CallerCrypto
	httpClient     *http.Client
	defaultTimeout time.Duration
}

func New(options Options) (*Client, error) {
	if strings.TrimSpace(options.BaseURL) == "" || strings.TrimSpace(options.APIKey) == "" {
		return nil, errors.New("base URL and API key are required")
	}
	base, err := url.Parse(options.BaseURL)
	if err != nil || (base.Scheme != "http" && base.Scheme != "https") || base.Host == "" || base.User != nil || base.RawQuery != "" || base.Fragment != "" {
		return nil, errors.New("base URL must be an http(s) URL without userinfo, query, or fragment")
	}
	u, err := url.Parse(strings.TrimRight(base.String(), "/") + "/external/v1/")
	if err != nil {
		return nil, errors.New("invalid base URL")
	}
	if options.DefaultTimeout == 0 {
		options.DefaultTimeout = 2 * time.Minute
	}
	if options.DefaultTimeout <= 0 {
		return nil, errors.New("default timeout must be positive")
	}
	if options.HTTPClient == nil {
		options.HTTPClient = &http.Client{}
	}
	httpClient := *options.HTTPClient
	httpClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Client{u, options.APIKey, options.Crypto, &httpClient, options.DefaultTimeout}, nil
}

func (c *Client) Capabilities(ctx context.Context) (CapabilitiesResponse, error) {
	var result CapabilitiesResponse
	err := c.request(ctx, http.MethodGet, "capabilities", nil, nil, &result)
	return result, err
}

func (c *Client) PrepareSubmission(ctx context.Context, req JobPreparationRequest) (JobPreparation, error) {
	if !validUUID(req.SubmissionID) || (req.ConversationHandle != "" && !validUUID(req.ConversationHandle)) {
		return JobPreparation{}, errors.New("invalid preparation submission or conversation ID")
	}
	if req.CallerIdentity == nil && c.crypto != nil {
		id := c.crypto.Identity()
		req.CallerIdentity = &JobPreparationCallerIdentity{id.CallerKeyID, id.AuthenticationPublic}
	}
	var result JobPreparation
	err := c.request(ctx, http.MethodPost, "jobs/preparations", req, nil, &result)
	if err == nil {
		expectedConversation := req.SubmissionID
		if req.ConversationHandle != "" {
			expectedConversation = req.ConversationHandle
		}
		if result.PreparationID != req.SubmissionID || result.ConversationID != expectedConversation {
			return JobPreparation{}, errors.New("preparation response does not match the requested submission and conversation")
		}
	}
	return result, err
}

func (c *Client) Submit(ctx context.Context, options SubmitOptions) (JobView, error) {
	if options.EnvelopeVersion != SchemaVersion {
		return JobView{}, errors.New("only schema-4 protected admissions are supported; downgrade is unavailable")
	}
	if options.MaxTransportRetries < 0 {
		return JobView{}, errors.New("max transport retries must be nonnegative")
	}
	if options.SubmissionID == "" {
		options.SubmissionID = NewUUID()
	}
	if !validUUID(options.SubmissionID) {
		return JobView{}, errors.New("invalid submission ID")
	}
	if options.Ciphertext == "" || !isASCII(options.Ciphertext) {
		return JobView{}, errors.New("encrypted compact envelope must be nonempty ASCII")
	}
	if options.ConversationHandle != "" && !validUUID(options.ConversationHandle) {
		return JobView{}, errors.New("invalid conversation handle")
	}
	digest := sha256.Sum256([]byte(options.Ciphertext))
	body := SubmitJobRequest{options.SubmissionID, options.ConversationHandle, EncryptedEnvelope{options.EnvelopeVersion, options.Ciphertext, hex.EncodeToString(digest[:])}, options.Requirements, len(options.Ciphertext)}
	payload, err := json.Marshal(body)
	if err != nil {
		return JobView{}, err
	}
	duration := options.MaxRetryDuration
	if duration == 0 {
		duration = c.defaultTimeout
	}
	if duration < 0 {
		return JobView{}, errors.New("max retry duration must be nonnegative")
	}
	deadlineCtx, cancel := context.WithTimeout(ctx, duration)
	defer cancel()
	var last error
	for attempt := 0; attempt <= options.MaxTransportRetries; attempt++ {
		var job JobView
		headers := http.Header{"Idempotency-Key": []string{options.SubmissionID}}
		err = c.request(deadlineCtx, http.MethodPost, "jobs", payload, headers, &job)
		if err == nil {
			expectedConversation := options.SubmissionID
			if options.ConversationHandle != "" {
				expectedConversation = options.ConversationHandle
			}
			if job.SubmissionID != options.SubmissionID || (options.ConversationHandle != "" && job.ConversationHandle != expectedConversation) || (options.ConversationHandle == "" && job.ConversationHandle != "" && job.ConversationHandle != expectedConversation) {
				return JobView{}, errors.New("submission response does not match the requested submission and conversation")
			}
			return job, nil
		}
		var apiErr *APIError
		if errors.As(err, &apiErr) || errors.Is(err, context.Canceled) {
			return JobView{}, err
		}
		last = err
		if attempt == options.MaxTransportRetries || options.MaxRetryDuration == 0 {
			break
		}
		backoff := 250 * time.Millisecond * time.Duration(1<<min(attempt, 20))
		if err = sleep(deadlineCtx, backoff); err != nil {
			break
		}
	}
	if errors.Is(deadlineCtx.Err(), context.DeadlineExceeded) {
		return JobView{}, submissionTimeout()
	}
	return JobView{}, last
}

func (c *Client) SubmitPlaintext(ctx context.Context, options PlaintextSubmission) (JobView, error) {
	if len(options.Images) > 0 {
		return c.submitImages(ctx, options)
	}
	crypto, err := c.requireCrypto()
	if err != nil {
		return JobView{}, err
	}
	if options.ConversationHandle != "" {
		if vision, ok := crypto.(interface {
			IsImageConversation(context.Context, string) (bool, error)
		}); ok {
			image, e := vision.IsImageConversation(ctx, options.ConversationHandle)
			if e != nil {
				return JobView{}, e
			}
			if image {
				options.Requirements.Operation = "image-chat"
				options.Requirements.Capabilities = []string{"textInput", "imageInput", "textOutput"}
			}
		}
	}
	if crypto.GenerationPolicy() == "bridge" && (options.Instructions != nil || options.MaxOutputTokens != 0) {
		return JobView{}, errors.New("schema-4 generation policy is configured at the Bridge; per-job overrides are unavailable")
	}
	if options.SubmissionID == "" {
		options.SubmissionID = NewUUID()
	}
	maxTokens := options.MaxOutputTokens
	if maxTokens == 0 {
		maxTokens = 2048
	}
	sealed, err := crypto.EncryptSubmission(ctx, EncryptedSubmissionInput{SubmissionID: options.SubmissionID, ConversationHandle: options.ConversationHandle, CallerKeyID: crypto.Identity().CallerKeyID, Content: options.Content, Instructions: options.Instructions, MaxOutputTokens: maxTokens, Requirements: options.Requirements})
	if err != nil {
		return JobView{}, err
	}
	job, err := c.Submit(ctx, SubmitOptions{sealed.Envelope.Ciphertext, options.Requirements, options.SubmissionID, options.ConversationHandle, sealed.Envelope.Version, options.MaxTransportRetries, options.MaxRetryDuration})
	if err != nil {
		return JobView{}, err
	}
	if err = crypto.AcknowledgeSubmission(ctx, options.SubmissionID, job); err != nil {
		return JobView{}, err
	}
	return job, nil
}

func (c *Client) GetJob(ctx context.Context, id string) (JobView, error) {
	if !validUUID(id) {
		return JobView{}, errors.New("invalid job ID")
	}
	var result JobView
	if err := c.request(ctx, http.MethodGet, "jobs/"+url.PathEscape(id), nil, nil, &result); err != nil {
		return JobView{}, err
	}
	if result.JobID != id {
		return JobView{}, errors.New("job response ID does not match the request")
	}
	return result, nil
}
func (c *Client) GetResult(ctx context.Context, id string) (EncryptedResult, error) {
	if !validUUID(id) {
		return EncryptedResult{}, errors.New("invalid job ID")
	}
	var result EncryptedResult
	if err := c.request(ctx, http.MethodGet, "jobs/"+url.PathEscape(id)+"/result", nil, nil, &result); err != nil {
		return EncryptedResult{}, err
	}
	if result.JobID != id {
		return EncryptedResult{}, errors.New("result response ID does not match the request")
	}
	return result, nil
}
func (c *Client) Cancel(ctx context.Context, id string) (JobView, error) {
	if !validUUID(id) {
		return JobView{}, errors.New("invalid job ID")
	}
	var result JobView
	if err := c.request(ctx, http.MethodPost, "jobs/"+url.PathEscape(id)+"/cancel", nil, nil, &result); err != nil {
		return JobView{}, err
	}
	if result.JobID != id {
		return JobView{}, errors.New("cancel response ID does not match the request")
	}
	return result, nil
}
func (c *Client) DecryptResult(ctx context.Context, result EncryptedResult) (string, error) {
	crypto, err := c.requireCrypto()
	if err != nil {
		return "", err
	}
	return crypto.DecryptResult(ctx, result)
}
func (c *Client) GetDecryptedResult(ctx context.Context, id string) (string, error) {
	result, err := c.GetResult(ctx, id)
	if err != nil {
		return "", err
	}
	return c.DecryptResult(ctx, result)
}
func (c *Client) WaitForResult(ctx context.Context, id string, options WaitOptions) (EncryptedResult, error) {
	timeout, maximum := options.Timeout, options.MaximumPollDelay
	if timeout == 0 {
		timeout = c.defaultTimeout
	}
	if maximum == 0 {
		maximum = 10 * time.Second
	}
	if timeout <= 0 || maximum <= 0 {
		return EncryptedResult{}, errors.New("wait durations must be positive")
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	delay := 250 * time.Millisecond
	for {
		job, err := c.GetJob(ctx, id)
		if err != nil {
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return EncryptedResult{}, observationTimeout()
			}
			return EncryptedResult{}, err
		}
		switch job.State {
		case JobCompleted:
			if job.ResultAvailable {
				result, err := c.GetResult(ctx, id)
				if err != nil && errors.Is(ctx.Err(), context.DeadlineExceeded) {
					return EncryptedResult{}, observationTimeout()
				}
				return result, err
			}
		case JobFailed, JobCancelled, JobUncertain, JobBlocked:
			guidance := RetryNone
			if job.State == JobFailed {
				guidance = RetryNewLogicalAttempt
			}
			return EncryptedResult{}, &APIError{Problem{"about:blank", "terminal_job_state", http.StatusConflict, fmt.Sprintf("Job %s ended in state %s.", id, job.State), "job_" + string(job.State), "", guidance, nil}}
		}
		if server := time.Duration(job.PollAfterMilliseconds) * time.Millisecond; server > delay {
			delay = server
		}
		if delay > maximum {
			delay = maximum
		}
		if err = sleep(ctx, delay); err != nil {
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return EncryptedResult{}, observationTimeout()
			}
			return EncryptedResult{}, err
		}
		if delay <= maximum/2 {
			delay *= 2
		} else {
			delay = maximum
		}
	}
}
func (c *Client) WaitForDecryptedResult(ctx context.Context, id string, options WaitOptions) (string, error) {
	result, err := c.WaitForResult(ctx, id, options)
	if err != nil {
		return "", err
	}
	return c.DecryptResult(ctx, result)
}

func (c *Client) request(ctx context.Context, method, path string, body any, headers http.Header, output any) error {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	var payload []byte
	var err error
	switch value := body.(type) {
	case nil:
	case []byte:
		payload = value
	default:
		payload, err = json.Marshal(value)
		if err != nil {
			return err
		}
	}
	rel, err := url.Parse(path)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL.ResolveReference(rel).String(), bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.apiKey)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for key, values := range headers {
		req.Header[key] = append([]string(nil), values...)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 12<<20+1))
	if err != nil {
		return err
	}
	if len(data) > 12<<20 {
		return errors.New("Kliques response exceeds 12 MiB")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		p := Problem{Type: "about:blank", Title: "request_failed", Status: resp.StatusCode, Detail: fmt.Sprintf("Kliques request failed with %d.", resp.StatusCode), Code: fmt.Sprintf("http_%d", resp.StatusCode), Retry: RetryNone}
		_ = json.Unmarshal(data, &p)
		if p.Status == 0 {
			p.Status = resp.StatusCode
		}
		return &APIError{p}
	}
	if len(bytes.TrimSpace(data)) == 0 {
		data = []byte("{}")
	}
	if err := validateRawResponse(data, output); err != nil {
		return fmt.Errorf("invalid Kliques response: %w", err)
	}
	if err := json.Unmarshal(data, output); err != nil {
		return fmt.Errorf("invalid Kliques response: %w", err)
	}
	if err := validateResponse(output); err != nil {
		return fmt.Errorf("invalid Kliques response: %w", err)
	}
	return nil
}

func validateRawResponse(data []byte, output any) error {
	var fields map[string]json.RawMessage
	decoder := json.NewDecoder(bytes.NewReader(data))
	if err := decoder.Decode(&fields); err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		if err != nil {
			return err
		}
		return errors.New("response contains trailing JSON data")
	}
	require := func(name string) (json.RawMessage, error) {
		value, ok := fields[name]
		if !ok || len(value) == 0 || bytes.Equal(value, []byte("null")) {
			return nil, fmt.Errorf("missing required %s", name)
		}
		return value, nil
	}
	switch output.(type) {
	case *CapabilitiesResponse:
		raw, err := require("schema_version")
		if err != nil {
			return err
		}
		var version string
		if err := json.Unmarshal(raw, &version); err != nil || version != "1.0" {
			return errors.New("capabilities schema_version must be exactly 1.0")
		}
		if raw, err = require("capabilities"); err != nil {
			return err
		}
		var rows []json.RawMessage
		if err := json.Unmarshal(raw, &rows); err != nil {
			return errors.New("capabilities must be an array")
		}
	case *JobView:
		for _, name := range []string{"job_id", "submission_id", "state", "result_available", "updated_at", "poll_after_milliseconds"} {
			if _, err := require(name); err != nil {
				return err
			}
		}
		var id, submission, state string
		if json.Unmarshal(fields["job_id"], &id) != nil || json.Unmarshal(fields["submission_id"], &submission) != nil || json.Unmarshal(fields["state"], &state) != nil {
			return errors.New("job identifiers and state must be strings")
		}
		if raw, exists := fields["conversation_handle"]; exists {
			var conversation string
			if json.Unmarshal(raw, &conversation) != nil {
				return errors.New("conversation_handle must be a string")
			}
		}
		var available bool
		if json.Unmarshal(fields["result_available"], &available) != nil {
			return errors.New("result_available must be a boolean")
		}
		var updated string
		if json.Unmarshal(fields["updated_at"], &updated) != nil {
			return errors.New("updated_at must be an RFC3339 string")
		}
		if _, err := time.Parse(time.RFC3339, updated); err != nil {
			return errors.New("updated_at must be valid RFC3339")
		}
		var poll int
		if json.Unmarshal(fields["poll_after_milliseconds"], &poll) != nil {
			return errors.New("poll_after_milliseconds must be an integer")
		}
	}
	return nil
}

func validateResponse(output any) error {
	switch value := output.(type) {
	case *CapabilitiesResponse:
		if value.SchemaVersion != "1.0" {
			return errors.New("capabilities schema_version must be exactly 1.0")
		}
		for i, capability := range value.Capabilities {
			if capability.Operation == "" || capability.BridgeID == "" || capability.DecryptionPublic == "" || capability.DecryptionKeyID == "" || capability.AuthenticationPublic == "" || capability.AuthenticationKeyID == "" {
				return fmt.Errorf("capability %d is incomplete", i)
			}
		}
	case *JobView:
		if !validUUID(value.JobID) || !validUUID(value.SubmissionID) || (value.ConversationHandle != "" && !validUUID(value.ConversationHandle)) || !validJobState(value.State) || value.PollAfterMilliseconds < 0 {
			return errors.New("job view is incomplete or invalid")
		}
	case *JobPreparation:
		if value.SchemaVersion != SchemaVersion || value.DeploymentID == "" || value.AccountID == "" || !validUUID(value.ConversationID) || !validUUID(value.PreparationID) || value.PromptMessageID == "" || value.CompletionMessageID == "" || value.PromptSequence < 1 || value.CompletionSequence != value.PromptSequence+1 || value.ExpectedPriorHead == "" || value.BridgeID == "" || (len(value.Recipients) == 0 && (value.SignedRecord == "" || value.SignedRecordSignature == "")) {
			return errors.New("schema-4 preparation is incomplete or invalid")
		}
	case *EncryptedResult:
		if !validUUID(value.JobID) || value.Envelope.Version != SchemaVersion || value.Envelope.Ciphertext == "" || value.Envelope.CiphertextSHA256 == "" {
			return errors.New("encrypted result is incomplete or invalid")
		}
	}
	return nil
}

func validJobState(state JobState) bool {
	switch state {
	case JobAccepted, JobQueued, JobClaimed, JobRunning, JobCompleted, JobFailed, JobCancelled, JobResultDeliveryPending, JobUncertain, JobBlocked:
		return true
	default:
		return false
	}
}

func (c *Client) requireCrypto() (CallerCrypto, error) {
	if c.crypto == nil {
		return nil, errors.New("a reviewed Caller crypto adapter is required for plaintext or decryption")
	}
	return c.crypto, nil
}
func submissionTimeout() error {
	return &APIError{Problem{"about:blank", "submission_timeout", 408, "The local submission deadline elapsed; admission may have succeeded. Check the original submission before retrying.", "submission_timeout", "", RetryCheckStatus, nil}}
}
func observationTimeout() error {
	return &APIError{Problem{"about:blank", "observation_timeout", 408, "The local observation timeout elapsed; the accepted job remains valid.", "observation_timeout", "", RetryCheckStatus, nil}}
}
func sleep(ctx context.Context, duration time.Duration) error {
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
func NewUUID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	b[6] = (b[6] & 15) | 64
	b[8] = (b[8] & 63) | 128
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
}
func validUUID(s string) bool {
	if len(s) != 36 || s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
		return false
	}
	for i, r := range s {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			continue
		}
		if !strings.ContainsRune("0123456789abcdefABCDEF", r) {
			return false
		}
	}
	return true
}
func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] > 127 {
			return false
		}
	}
	return true
}
