package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kliques/kliques-go/client"
	kcrypto "github.com/kliques/kliques-go/crypto"
	"github.com/kliques/kliques-go/store"
)

const passphrase = "a minimal example protected store passphrase with 32 bytes"

func setup(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "store.json")
	t.Setenv("KLIQUES_STORE_PATH", path)
	t.Setenv("KLIQUES_STORE_PASSPHRASE", passphrase)
	t.Setenv("KLIQUES_API_KEY", "example-test-key")
	t.Setenv("KLIQUES_ACCOUNT_ID", "test-account")
	t.Setenv("KLIQUES_BRIDGE_ID", "")
	t.Setenv("KLIQUES_CONVERSATION_HANDLE", "")
	t.Setenv("KLIQUES_SUBMISSION_ID", "")
	t.Setenv("KLIQUES_TIMEOUT_SECONDS", "")
	return path
}

func invoke(t *testing.T, args ...string) (string, string, error) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	err := run(context.Background(), args, &stdout, &stderr)
	return stdout.String(), stderr.String(), err
}

func TestInitPersistsIdentityAndAccountWithoutPrivateKeysOnStdout(t *testing.T) {
	path := setup(t)
	t.Setenv("KLIQUES_API_KEY", "")
	stdout, stderr, err := invoke(t, "init")
	if err != nil || stderr != "" {
		t.Fatalf("stdout=%q stderr=%q err=%v", stdout, stderr, err)
	}
	var public client.CallerIdentity
	if err := json.Unmarshal([]byte(stdout), &public); err != nil || public.CallerKeyID == "" || public.AuthenticationPublic == "" || strings.Contains(stdout, "private") {
		t.Fatalf("public identity: %q: %v", stdout, err)
	}
	second, _, err := invoke(t, "init")
	if err != nil || second != stdout {
		t.Fatalf("identity changed: %q %q %v", stdout, second, err)
	}
	protected, err := store.NewEncryptedFile(path, passphrase)
	if err != nil {
		t.Fatal(err)
	}
	private, err := loadIdentity(context.Background(), protected)
	if err != nil || private.PublicIdentity() != public {
		t.Fatalf("private identity mismatch: %v", err)
	}
	account, found, err := protected.Get(context.Background(), accountKey)
	if err != nil || !found || account != "test-account" {
		t.Fatalf("account=%q found=%t err=%v", account, found, err)
	}
	data, err := os.ReadFile(path)
	if err != nil || strings.Contains(string(data), private.AuthenticationPrivate) || strings.Contains(string(data), private.SigningPrivate) {
		t.Fatalf("plaintext keys found in protected file: %v", err)
	}
	wrong, err := store.NewEncryptedFile(path, strings.Repeat("x", 32))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := loadIdentity(context.Background(), wrong); err == nil {
		t.Fatal("wrong passphrase opened store")
	}
}

func TestHelpAndConfigurationErrorsAreOffline(t *testing.T) {
	setup(t)
	for _, args := range [][]string{nil, {"help"}, {"-h"}, {"--help"}} {
		stdout, _, err := invoke(t, args...)
		if err != nil || !strings.Contains(stdout, "status <job-id>") {
			t.Fatalf("%v: %q %v", args, stdout, err)
		}
	}
	if _, _, err := invoke(t, "submit", " "); err == nil {
		t.Fatal("empty prompt accepted")
	}
	if _, _, err := invoke(t, "status", "bad"); err == nil {
		t.Fatal("bad job ID accepted")
	}
	t.Setenv("KLIQUES_API_KEY", "")
	if _, _, err := invoke(t, "capabilities"); err == nil || !strings.Contains(err.Error(), "KLIQUES_API_KEY") {
		t.Fatalf("missing key: %v", err)
	}
	t.Setenv("KLIQUES_STORE_PASSPHRASE", "short")
	if _, _, err := invoke(t, "init"); err == nil || !strings.Contains(err.Error(), "32 bytes") {
		t.Fatalf("short passphrase: %v", err)
	}
}

func TestCapabilityAndJobCommandsUseLocalHTTP(t *testing.T) {
	setup(t)
	const id = "12345678-1234-1234-1234-000000000010"
	const submission = "12345678-1234-1234-1234-000000000011"
	var calls []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, r.Method+" "+r.URL.Path)
		if r.Header.Get("Authorization") != "Bearer example-test-key" {
			t.Errorf("wrong authorization")
		}
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/external/v1/capabilities" {
			_ = json.NewEncoder(w).Encode(client.CapabilitiesResponse{SchemaVersion: "1.0", Capabilities: []client.Capability{
				{Operation: "chat", BridgeID: "bridge", Model: "model", InputModalities: []string{"text"}, OutputModalities: []string{"text"}, JobProtocolVersion: client.SchemaVersion, DecryptionPublic: "x", DecryptionKeyID: "x", AuthenticationPublic: "x", AuthenticationKeyID: "x"},
				{Operation: "chat", BridgeID: "legacy", InputModalities: []string{"text"}, OutputModalities: []string{"text"}, JobProtocolVersion: "3.0", DecryptionPublic: "x", DecryptionKeyID: "x", AuthenticationPublic: "x", AuthenticationKeyID: "x"},
			}})
			return
		}
		state := client.JobRunning
		if r.Method == http.MethodPost {
			state = client.JobCancelled
		}
		_ = json.NewEncoder(w).Encode(client.JobView{JobID: id, SubmissionID: submission, State: state, UpdatedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), PollAfterMilliseconds: 250})
	}))
	defer server.Close()
	t.Setenv("KLIQUES_API_ORIGIN", server.URL)
	t.Setenv("KLIQUES_STORE_PASSPHRASE", "")
	stdout, stderr, err := invoke(t, "capabilities")
	if err != nil || stderr != "" || stdout != "chat\tbridge\tmodel\n" {
		t.Fatalf("capabilities: %q %q %v", stdout, stderr, err)
	}
	for _, tc := range []struct {
		command string
		state   client.JobState
	}{{"status", client.JobRunning}, {"cancel", client.JobCancelled}} {
		stdout, stderr, err = invoke(t, tc.command, id)
		var job client.JobView
		if err != nil || stderr != "" || json.Unmarshal([]byte(stdout), &job) != nil || job.State != tc.state {
			t.Fatalf("%s: %q %q %v", tc.command, stdout, stderr, err)
		}
	}
	if got := strings.Join(calls, ","); got != "GET /external/v1/capabilities,GET /external/v1/jobs/"+id+",POST /external/v1/jobs/"+id+"/cancel" {
		t.Fatalf("calls: %s", got)
	}
}

func TestTypedAPIError(t *testing.T) {
	setup(t)
	const id = "12345678-1234-1234-1234-000000000010"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprint(w, `{"title":"missing","status":404,"detail":"not found","code":"job_not_found","retry":"none"}`)
	}))
	defer server.Close()
	t.Setenv("KLIQUES_API_ORIGIN", server.URL)
	stdout, stderr, err := invoke(t, "status", id)
	var apiErr *client.APIError
	if stdout != "" || stderr != "" || !errors.As(err, &apiErr) || apiErr.Problem.Code != "job_not_found" || apiErr.Problem.Retry != client.RetryNone {
		t.Fatalf("stdout=%q stderr=%q err=%v", stdout, stderr, err)
	}
}

func TestCapabilitySelectionRejectsAmbiguousBridges(t *testing.T) {
	row := client.Capability{Operation: "chat", BridgeID: "first", InputModalities: []string{"text"}, OutputModalities: []string{"text"}, JobProtocolVersion: client.SchemaVersion, SignedRecord: "signed", SignedRecordSignature: "signature"}
	other := row
	other.BridgeID = "second"
	if _, err := kcrypto.SelectCapability([]client.Capability{row, other}, "", "chat"); err == nil || !strings.Contains(err.Error(), "specify bridge ID") {
		t.Fatalf("ambiguity: %v", err)
	}
	selected, err := kcrypto.SelectCapability([]client.Capability{row, other}, "second", "chat")
	if err != nil || selected.BridgeID != "second" {
		t.Fatalf("selected=%+v err=%v", selected, err)
	}
}
