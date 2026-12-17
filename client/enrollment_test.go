package client

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const enrollmentID = "32345678-1234-4234-8234-123456789abc"

type enrollmentSignerFunc func(context.Context, string) (string, error)

func (f enrollmentSignerFunc) SignProofMessage(ctx context.Context, message string) (string, error) {
	return f(ctx, message)
}

func TestCallerEnrollmentProvesExactChallenge(t *testing.T) {
	var methods []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		methods = append(methods, r.Method)
		if r.Header.Get("Authorization") != "" {
			t.Fatal("legacy enrollment must not send Authorization")
		}
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/challenge") {
			_, _ = w.Write([]byte(`{"enrollment_id":"` + enrollmentID + `","challenge":"challenge","caller_key_id":"caller","signing_key_id":"signing","proof_message":"exact bound message","expires_at":"2026-12-12T00:05:00Z"}`))
			return
		}
		var body map[string]string
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		if len(body) != 1 || body["signature"] != canonicalSignature() {
			t.Fatalf("unexpected proof body: %#v", body)
		}
		_, _ = w.Write([]byte(`{"enrollment_id":"` + enrollmentID + `","state":"proven","caller_key_id":"caller","fingerprint":"fingerprint"}`))
	}))
	defer server.Close()

	signer := enrollmentSignerFunc(func(_ context.Context, message string) (string, error) {
		if message != "exact bound message" {
			t.Fatalf("unexpected proof message: %q", message)
		}
		return canonicalSignature(), nil
	})
	client, err := NewCallerEnrollmentClient(CallerEnrollmentOptions{BaseURL: server.URL, Signer: signer})
	if err != nil {
		t.Fatal(err)
	}
	proof, err := client.Prove(context.Background(), enrollmentID)
	if err != nil {
		t.Fatal(err)
	}
	if proof.State != "proven" {
		t.Fatalf("unexpected proof: %#v", proof)
	}
	if strings.Join(methods, ",") != "GET,POST" {
		t.Fatalf("unexpected methods: %v", methods)
	}
}

func TestCallerEnrollmentRejectsInvalidInputBeforeProof(t *testing.T) {
	posts := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/challenge") {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"enrollment_id":"` + enrollmentID + `","challenge":"challenge","caller_key_id":"caller","signing_key_id":"signing","proof_message":"message","expires_at":"2026-12-12T00:05:00Z"}`))
			return
		}
		posts++
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	client, err := NewCallerEnrollmentClient(CallerEnrollmentOptions{
		BaseURL: server.URL,
		Signer: enrollmentSignerFunc(func(context.Context, string) (string, error) {
			return "not-a-signature", nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = client.Prove(context.Background(), "not-a-uuid"); err == nil {
		t.Fatal("expected invalid UUID to fail")
	}
	if _, err = client.Prove(context.Background(), enrollmentID); err == nil {
		t.Fatal("expected invalid signature to fail")
	}
	if posts != 0 {
		t.Fatalf("proof posted after invalid signature: %d", posts)
	}
}

func TestCallerEnrollmentPreservesAPIProblem(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"type":"https://example.test/problem","title":"conflict","status":409,"detail":"already proven","code":"enrollment_conflict","trace_id":"trace","retry":"operator_resolution","troubleshooting":["Review the enrollment status."]}`))
	}))
	defer server.Close()
	client, err := NewCallerEnrollmentClient(CallerEnrollmentOptions{
		BaseURL: server.URL,
		Signer: enrollmentSignerFunc(func(context.Context, string) (string, error) {
			return "", errors.New("signer should not run")
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.Prove(context.Background(), enrollmentID)
	var apiError *APIError
	if !errors.As(err, &apiError) {
		t.Fatalf("expected APIError, got %v", err)
	}
	if apiError.Problem.Code != "enrollment_conflict" || apiError.Problem.Retry != RetryOperatorResolution {
		t.Fatalf("unexpected problem: %#v", apiError.Problem)
	}
	if len(apiError.Problem.Troubleshooting) != 1 || apiError.Problem.Troubleshooting[0] != "Review the enrollment status." {
		t.Fatalf("unexpected troubleshooting guidance: %v", apiError.Problem.Troubleshooting)
	}
}

func canonicalSignature() string {
	return base64.RawURLEncoding.EncodeToString(make([]byte, 64))
}
