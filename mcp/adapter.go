// Package mcp exposes Kliques operations as a local JSON-RPC 2.0 MCP server.
package mcp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"sync"

	"github.com/kliques/kliques-go/client"
)

const (
	// MaxFrameBytes is the maximum NDJSON request frame, excluding its newline.
	MaxFrameBytes = 512 * 1024
	// MaxPromptBytes is the maximum UTF-8 byte length of a submitted prompt.
	MaxPromptBytes = 256 * 1024
	// MaxAttempts is the maximum number of live attempt mappings retained per session.
	MaxAttempts = 1024

	protocolVersion = "2025-06-18"
	serverName      = "kliques-mcp"
	serverVersion   = "0.1.0-preview.1"
)

// Operations is the subset of the Kliques client used by the MCP adapter.
type Operations interface {
	Capabilities(context.Context) (client.CapabilitiesResponse, error)
	SubmitPlaintext(context.Context, client.PlaintextSubmission) (client.JobView, error)
	GetJob(context.Context, string) (client.JobView, error)
	GetDecryptedResult(context.Context, string) (string, error)
	Cancel(context.Context, string) (client.JobView, error)
}

var _ Operations = (*client.Client)(nil)

var (
	uuidPattern     = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	safeCodePattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
)

var tools = []any{
	map[string]any{
		"name": "kliques_capabilities", "description": "List currently eligible released Kliques operations and capabilities.",
		"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}, "additionalProperties": false},
	},
	map[string]any{
		"name": "kliques_submit_job", "description": "Encrypt and submit one asynchronous Kliques inference job.",
		"inputSchema": map[string]any{
			"type": "object", "required": []string{"attempt_id", "content", "requirements"},
			"properties": map[string]any{
				"attempt_id":          map[string]any{"type": "string", "format": "uuid"},
				"content":             map[string]any{"type": "string", "minLength": 1},
				"conversation_handle": map[string]any{"type": "string", "format": "uuid"},
				"requirements":        map[string]any{"type": "object"},
			}, "additionalProperties": false,
		},
	},
	map[string]any{
		"name": "kliques_get_job", "description": "Read content-free lifecycle state for a known job or live attempt.",
		"inputSchema": map[string]any{
			"type": "object", "properties": map[string]any{
				"job_id":     map[string]any{"type": "string", "format": "uuid"},
				"attempt_id": map[string]any{"type": "string", "format": "uuid"},
			}, "additionalProperties": false,
		},
	},
	map[string]any{
		"name": "kliques_get_result", "description": "Retrieve and locally decrypt an authorized job result.",
		"inputSchema": map[string]any{
			"type": "object", "required": []string{"job_id"},
			"properties": map[string]any{"job_id": map[string]any{"type": "string", "format": "uuid"}}, "additionalProperties": false,
		},
	},
	map[string]any{
		"name": "kliques_cancel_job", "description": "Request idempotent cancellation of an authorized job.",
		"inputSchema": map[string]any{
			"type": "object", "required": []string{"job_id"},
			"properties": map[string]any{"job_id": map[string]any{"type": "string", "format": "uuid"}}, "additionalProperties": false,
		},
	},
}

type invalidParamsError struct{ message string }

func (e *invalidParamsError) Error() string { return e.message }

type publicToolError struct{ code, message string }

func (e *publicToolError) Error() string { return e.message }

type attempt struct {
	hash  string
	jobID string
	ready chan struct{}
	err   error
}

// KliquesMcpAdapter dispatches MCP requests while retaining session-local idempotency mappings.
type KliquesMcpAdapter struct {
	client Operations

	mu       sync.Mutex
	attempts map[string]*attempt
	order    []string
}

// NewAdapter creates a Kliques MCP adapter.
func NewAdapter(client Operations) *KliquesMcpAdapter {
	return NewKliquesMcpAdapter(client)
}

// NewKliquesMcpAdapter creates a Kliques MCP adapter.
func NewKliquesMcpAdapter(client Operations) *KliquesMcpAdapter {
	return &KliquesMcpAdapter{client: client, attempts: make(map[string]*attempt), order: make([]string, 0, MaxAttempts)}
}

// Handle dispatches a decoded JSON value using a background context. A nil result
// denotes a JSON-RPC notification, for which no response is emitted.
func (a *KliquesMcpAdapter) Handle(value any) any {
	return a.HandleContext(context.Background(), value)
}

// HandleContext dispatches a decoded JSON value.
func (a *KliquesMcpAdapter) HandleContext(ctx context.Context, value any) any {
	request, ok := asRecord(value)
	if !ok {
		return rpcError(nil, -32600, "Invalid Request")
	}
	idValue, hasID := request["id"]
	if !hasID {
		return nil
	}
	id := recoverID(idValue)
	version, _ := request["jsonrpc"].(string)
	method, methodOK := request["method"].(string)
	if version != "2.0" || !methodOK || method == "" || !validID(idValue) {
		return rpcError(id, -32600, "Invalid Request")
	}
	params, hasParams := request["params"]
	var result any
	var err error
	switch method {
	case "initialize":
		if err = validateMethodParams(params, hasParams); err == nil {
			result = map[string]any{
				"protocolVersion": protocolVersion,
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo":      map[string]any{"name": serverName, "version": serverVersion},
			}
		}
	case "notifications/initialized":
		err = validateMethodParams(params, hasParams)
		if err == nil {
			result = map[string]any{}
		}
	case "tools/list":
		if err = validateMethodParams(params, hasParams); err == nil {
			result = map[string]any{"tools": tools}
		}
	case "tools/call":
		result, err = a.call(ctx, params)
	default:
		return rpcError(id, -32601, "Method not found")
	}
	if err != nil {
		var invalid *invalidParamsError
		if errors.As(err, &invalid) {
			return rpcError(id, -32602, "Invalid params")
		}
		return rpcError(id, -32603, "Internal error")
	}
	return map[string]any{"jsonrpc": "2.0", "id": id, "result": result}
}

// Bootstrap constructs the customer-owned Kliques operations used by an MCP process.
type Bootstrap func(context.Context) (Operations, error)

// RunStdioBootstrap initializes operations and then serves newline-delimited JSON-RPC.
func RunStdioBootstrap(ctx context.Context, bootstrap Bootstrap, input io.Reader, output io.Writer) error {
	operations, err := bootstrap(ctx)
	if err != nil {
		return err
	}
	return RunStdioContext(ctx, operations, input, output)
}

// RunStdio serves newline-delimited JSON-RPC on the supplied streams.
func RunStdio(client Operations, input io.Reader, output io.Writer) error {
	return RunStdioContext(context.Background(), client, input, output)
}

// RunStdioContext serves newline-delimited JSON-RPC and bounds each input frame to MaxFrameBytes.
func RunStdioContext(ctx context.Context, client Operations, input io.Reader, output io.Writer) error {
	adapter := NewAdapter(client)
	reader := bufio.NewReaderSize(input, 64*1024)
	var frame bytes.Buffer
	discarding := false

	for {
		segment, readErr := reader.ReadSlice('\n')
		ended := len(segment) > 0 && segment[len(segment)-1] == '\n'
		if ended {
			segment = segment[:len(segment)-1]
		}
		if !discarding {
			if frame.Len()+len(segment) > MaxFrameBytes {
				if err := writeResponse(output, rpcError(nil, -32600, "Request frame too large")); err != nil {
					return err
				}
				frame.Reset()
				discarding = true
			} else {
				_, _ = frame.Write(segment)
			}
		}
		if ended {
			if !discarding {
				line := bytes.TrimSpace(frame.Bytes())
				if len(line) > 0 {
					if err := dispatchLine(ctx, adapter, output, line); err != nil {
						return err
					}
				}
			}
			frame.Reset()
			discarding = false
		}
		if readErr != nil {
			if errors.Is(readErr, bufio.ErrBufferFull) {
				continue
			}
			if errors.Is(readErr, io.EOF) {
				return nil
			}
			return readErr
		}
	}
}

func dispatchLine(ctx context.Context, adapter *KliquesMcpAdapter, output io.Writer, line []byte) error {
	var value any
	if err := json.Unmarshal(line, &value); err != nil {
		return writeResponse(output, rpcError(nil, -32700, "Parse error"))
	}
	response := adapter.HandleContext(ctx, value)
	if response == nil {
		return nil
	}
	return writeResponse(output, response)
}

func writeResponse(output io.Writer, response any) error {
	payload, err := json.Marshal(response)
	if err != nil {
		return err
	}
	payload = append(payload, '\n')
	for len(payload) != 0 {
		n, writeErr := output.Write(payload)
		if n > 0 {
			payload = payload[n:]
		}
		if writeErr != nil {
			return writeErr
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}

func (a *KliquesMcpAdapter) call(ctx context.Context, params any) (map[string]any, error) {
	name, args, err := parseInvocation(params)
	if err != nil {
		return nil, err
	}
	result, invokeErr := a.invoke(ctx, name, args)
	if invokeErr != nil {
		failure, _ := json.Marshal(publicToolFailure(invokeErr))
		return map[string]any{
			"isError": true,
			"content": []any{map[string]any{"type": "text", "text": string(failure)}},
		}, nil
	}
	encoded, marshalErr := json.Marshal(result)
	if marshalErr != nil {
		return nil, marshalErr
	}
	return map[string]any{
		"content": []any{map[string]any{"type": "text", "text": string(encoded)}},
	}, nil
}

func (a *KliquesMcpAdapter) invoke(ctx context.Context, name string, args map[string]any) (any, error) {
	switch name {
	case "kliques_capabilities":
		return a.client.Capabilities(ctx)
	case "kliques_submit_job":
		attemptID, content, requirements, conversationHandle, err := submitFields(args)
		if err != nil {
			return nil, err
		}
		hash := hashRequest(attemptID, content, requirements, conversationHandle)
		known, owner := a.startAttempt(attemptID, hash)
		if owner == nil {
			if known.hash != hash {
				return nil, &publicToolError{"idempotency_conflict", "Changed intent under an existing attempt ID."}
			}
			select {
			case <-known.ready:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			if known.err != nil {
				return nil, known.err
			}
			return a.client.GetJob(ctx, known.jobID)
		}
		job, submitErr := a.client.SubmitPlaintext(ctx, client.PlaintextSubmission{
			SubmissionID: attemptID, Content: content, Requirements: requirements, ConversationHandle: conversationHandle,
		})
		a.finishAttempt(attemptID, owner, job.JobID, submitErr)
		return job, submitErr
	case "kliques_get_job":
		jobID, err := a.resolveJobID(ctx, args)
		if err != nil {
			return nil, err
		}
		return a.client.GetJob(ctx, jobID)
	case "kliques_get_result":
		jobID, err := uuidField(args, "job_id")
		if err != nil {
			return nil, err
		}
		output, err := a.client.GetDecryptedResult(ctx, jobID)
		if err != nil {
			return nil, err
		}
		return map[string]any{"output": output}, nil
	case "kliques_cancel_job":
		jobID, err := uuidField(args, "job_id")
		if err != nil {
			return nil, err
		}
		return a.client.Cancel(ctx, jobID)
	default:
		return nil, &invalidParamsError{"Unknown Kliques MCP tool."}
	}
}

func (a *KliquesMcpAdapter) startAttempt(id, hash string) (*attempt, *attempt) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if existing := a.attempts[id]; existing != nil {
		return existing, nil
	}
	entry := &attempt{hash: hash, ready: make(chan struct{})}
	for len(a.attempts) >= MaxAttempts {
		oldest := a.order[0]
		delete(a.attempts, oldest)
		a.order = a.order[1:]
	}
	a.attempts[id] = entry
	a.order = append(a.order, id)
	return entry, entry
}

func (a *KliquesMcpAdapter) finishAttempt(id string, owner *attempt, jobID string, err error) {
	if err != nil {
		a.mu.Lock()
		if a.attempts[id] == owner {
			delete(a.attempts, id)
			for index, value := range a.order {
				if value == id {
					a.order = append(a.order[:index], a.order[index+1:]...)
					break
				}
			}
		}
		owner.err = err
		a.mu.Unlock()
		close(owner.ready)
		return
	}
	a.mu.Lock()
	owner.jobID = jobID
	a.mu.Unlock()
	close(owner.ready)
}

func (a *KliquesMcpAdapter) resolveJobID(ctx context.Context, args map[string]any) (string, error) {
	if _, ok := args["job_id"]; ok {
		return uuidField(args, "job_id")
	}
	attemptID, err := uuidField(args, "attempt_id")
	if err != nil {
		return "", err
	}
	a.mu.Lock()
	entry := a.attempts[attemptID]
	a.mu.Unlock()
	if entry == nil {
		return "", &publicToolError{"job_id_unavailable", "This live session has no matching attempt."}
	}
	select {
	case <-entry.ready:
	case <-ctx.Done():
		return "", ctx.Err()
	}
	if entry.err != nil {
		return "", entry.err
	}
	return entry.jobID, nil
}

func parseInvocation(value any) (string, map[string]any, error) {
	invocation, ok := asRecord(value)
	if !ok {
		return "", nil, &invalidParamsError{"Invalid tool invocation."}
	}
	if err := onlyFields(invocation, "name", "arguments"); err != nil {
		return "", nil, &invalidParamsError{err.Error()}
	}
	name, err := nonemptyString(invocation, "name")
	if err != nil {
		return "", nil, &invalidParamsError{err.Error()}
	}
	args := map[string]any{}
	if raw, exists := invocation["arguments"]; exists {
		args, ok = asRecord(raw)
		if !ok {
			return "", nil, &invalidParamsError{"Invalid tool invocation."}
		}
	}
	if err = validateToolArguments(name, args); err != nil {
		return "", nil, &invalidParamsError{err.Error()}
	}
	return name, args, nil
}

func validateToolArguments(name string, args map[string]any) error {
	switch name {
	case "kliques_capabilities":
		return onlyFields(args)
	case "kliques_submit_job":
		if err := onlyFields(args, "attempt_id", "content", "conversation_handle", "requirements"); err != nil {
			return err
		}
		_, _, _, _, err := submitFields(args)
		return err
	case "kliques_get_job":
		if err := onlyFields(args, "job_id", "attempt_id"); err != nil {
			return err
		}
		_, hasJob := args["job_id"]
		_, hasAttempt := args["attempt_id"]
		if hasJob == hasAttempt {
			return errors.New("exactly one of job_id and attempt_id is required")
		}
		if hasJob {
			_, err := uuidField(args, "job_id")
			return err
		}
		_, err := uuidField(args, "attempt_id")
		return err
	case "kliques_get_result", "kliques_cancel_job":
		if err := onlyFields(args, "job_id"); err != nil {
			return err
		}
		_, err := uuidField(args, "job_id")
		return err
	default:
		return errors.New("unknown Kliques MCP tool")
	}
}

func submitFields(args map[string]any) (string, string, client.JobRequirements, string, error) {
	attemptID, err := uuidField(args, "attempt_id")
	if err != nil {
		return "", "", client.JobRequirements{}, "", err
	}
	content, err := nonemptyString(args, "content")
	if err != nil || len(content) > MaxPromptBytes {
		if err == nil {
			err = errors.New("content exceeds its byte limit")
		}
		return "", "", client.JobRequirements{}, "", err
	}
	conversationHandle := ""
	if _, ok := args["conversation_handle"]; ok {
		conversationHandle, err = uuidField(args, "conversation_handle")
		if err != nil {
			return "", "", client.JobRequirements{}, "", err
		}
	}
	requirements, err := requirementsField(args["requirements"])
	return attemptID, content, requirements, conversationHandle, err
}

func requirementsField(value any) (client.JobRequirements, error) {
	input, ok := asRecord(value)
	if !ok {
		return client.JobRequirements{}, errors.New("requirements must be an object")
	}
	if err := onlyFields(input, "operation", "target_bridge_id", "capabilities"); err != nil {
		return client.JobRequirements{}, err
	}
	operation, err := nonemptyString(input, "operation")
	if err != nil {
		return client.JobRequirements{}, err
	}
	if len(operation) > 64 {
		return client.JobRequirements{}, errors.New("requirements.operation exceeds its byte limit")
	}
	result := client.JobRequirements{Operation: operation}
	if _, ok := input["target_bridge_id"]; ok {
		result.TargetBridgeID, err = uuidField(input, "target_bridge_id")
		if err != nil {
			return client.JobRequirements{}, err
		}
	}
	if raw, ok := input["capabilities"]; ok {
		var items []any
		switch values := raw.(type) {
		case []any:
			items = values
		case []string:
			items = make([]any, len(values))
			for index := range values {
				items[index] = values[index]
			}
		default:
			return client.JobRequirements{}, errors.New("requirements.capabilities must be a bounded string array")
		}
		result.Capabilities = make([]string, len(items))
		for index, item := range items {
			value, ok := item.(string)
			if !ok || len(value) > 64 {
				return client.JobRequirements{}, errors.New("requirements.capabilities must be a bounded string array")
			}
			result.Capabilities[index] = value
		}
	}
	return result, nil
}

func hashRequest(attemptID, content string, requirements client.JobRequirements, conversationHandle string) string {
	type hashInput struct {
		AttemptID          string                 `json:"attempt_id"`
		Content            string                 `json:"content"`
		Requirements       client.JobRequirements `json:"requirements"`
		ConversationHandle string                 `json:"conversation_handle,omitempty"`
	}
	payload, _ := json.Marshal(hashInput{attemptID, content, requirements, conversationHandle})
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
}

func publicToolFailure(failure error) map[string]any {
	result := map[string]any{
		"error": "kliques_tool_error", "code": "kliques_operation_failed", "message": "Kliques operation failed.",
	}
	var public *publicToolError
	if errors.As(failure, &public) {
		result["code"] = public.code
		result["message"] = public.message
		return result
	}
	var apiErr *client.APIError
	if errors.As(failure, &apiErr) && safeCodePattern.MatchString(apiErr.Problem.Code) {
		result["code"] = apiErr.Problem.Code
		switch apiErr.Problem.Retry {
		case client.RetryNone, client.RetrySameRequest, client.RetryNewLogicalAttempt, client.RetryCheckStatus, client.RetryOperatorResolution:
			result["retry"] = string(apiErr.Problem.Retry)
		}
	}
	return result
}

func validateMethodParams(params any, supplied bool) error {
	if !supplied {
		return nil
	}
	if _, ok := asRecord(params); !ok {
		return &invalidParamsError{"Method params must be an object."}
	}
	return nil
}

func asRecord(value any) (map[string]any, bool) {
	result, ok := value.(map[string]any)
	return result, ok && result != nil
}

func onlyFields(value map[string]any, allowed ...string) error {
	set := make(map[string]struct{}, len(allowed))
	for _, field := range allowed {
		set[field] = struct{}{}
	}
	for field := range value {
		if _, ok := set[field]; !ok {
			return fmt.Errorf("unsupported field %q", field)
		}
	}
	return nil
}

func nonemptyString(value map[string]any, field string) (string, error) {
	result, ok := value[field].(string)
	if !ok || result == "" {
		return "", fmt.Errorf("%s must be a nonempty string", field)
	}
	return result, nil
}

func uuidField(value map[string]any, field string) (string, error) {
	result, err := nonemptyString(value, field)
	if err != nil || !uuidPattern.MatchString(result) {
		return "", fmt.Errorf("%s must be a UUID", field)
	}
	return result, nil
}

func validID(value any) bool {
	if value == nil {
		return true
	}
	if _, ok := value.(string); ok {
		return true
	}
	number, ok := numericValue(value)
	return ok && !math.IsNaN(number) && !math.IsInf(number, 0)
}

func recoverID(value any) any {
	if validID(value) {
		return value
	}
	return nil
}

func numericValue(value any) (float64, bool) {
	switch number := value.(type) {
	case int:
		return float64(number), true
	case int8:
		return float64(number), true
	case int16:
		return float64(number), true
	case int32:
		return float64(number), true
	case int64:
		return float64(number), true
	case uint:
		return float64(number), true
	case uint8:
		return float64(number), true
	case uint16:
		return float64(number), true
	case uint32:
		return float64(number), true
	case uint64:
		return float64(number), true
	case float32:
		return float64(number), true
	case float64:
		return number, true
	case json.Number:
		result, err := number.Float64()
		return result, err == nil
	default:
		return 0, false
	}
}

func rpcError(id any, code int, message string) map[string]any {
	return map[string]any{
		"jsonrpc": "2.0", "id": id,
		"error": map[string]any{"code": code, "message": message},
	}
}
