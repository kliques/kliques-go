package client

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const maxEnrollmentFieldLength = 1_048_576

type EnrollmentSigner interface {
	SignProofMessage(context.Context, string) (string, error)
}

type CallerEnrollmentOptions struct {
	BaseURL        string
	Signer         EnrollmentSigner
	HTTPClient     *http.Client
	DefaultTimeout time.Duration
}

type CallerEnrollmentChallenge struct {
	EnrollmentID string `json:"enrollment_id"`
	Challenge    string `json:"challenge"`
	CallerKeyID  string `json:"caller_key_id"`
	SigningKeyID string `json:"signing_key_id"`
	ProofMessage string `json:"proof_message"`
	ExpiresAt    string `json:"expires_at"`
}

type CallerEnrollmentProof struct {
	EnrollmentID string `json:"enrollment_id"`
	State        string `json:"state"`
	CallerKeyID  string `json:"caller_key_id"`
	Fingerprint  string `json:"fingerprint"`
}

type CallerEnrollmentClient struct {
	baseURL        *url.URL
	signer         EnrollmentSigner
	httpClient     *http.Client
	defaultTimeout time.Duration
}

func NewCallerEnrollmentClient(options CallerEnrollmentOptions) (*CallerEnrollmentClient, error) {
	if strings.TrimSpace(options.BaseURL) == "" || options.Signer == nil {
		return nil, errors.New("base URL and enrollment signer are required")
	}
	base, err := url.Parse(options.BaseURL)
	if err != nil || (base.Scheme != "http" && base.Scheme != "https") || base.Host == "" || base.User != nil || base.RawQuery != "" || base.Fragment != "" {
		return nil, errors.New("base URL must be an http(s) URL without userinfo, query, or fragment")
	}
	apiBase, err := url.Parse(strings.TrimRight(base.String(), "/") + "/external/v1/")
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
	return &CallerEnrollmentClient{apiBase, options.Signer, &httpClient, options.DefaultTimeout}, nil
}

func (c *CallerEnrollmentClient) Prove(ctx context.Context, enrollmentID string) (CallerEnrollmentProof, error) {
	if !validUUID(enrollmentID) {
		return CallerEnrollmentProof{}, errors.New("enrollment ID must be a UUID")
	}
	path := "caller-enrollments/" + url.PathEscape(enrollmentID)
	var challenge CallerEnrollmentChallenge
	if err := c.request(ctx, http.MethodGet, path+"/challenge", nil, &challenge); err != nil {
		return CallerEnrollmentProof{}, err
	}
	if err := validateEnrollmentChallenge(challenge, enrollmentID); err != nil {
		return CallerEnrollmentProof{}, err
	}
	signature, err := c.signer.SignProofMessage(ctx, challenge.ProofMessage)
	if err != nil {
		return CallerEnrollmentProof{}, err
	}
	if err = validateEnrollmentSignature(signature); err != nil {
		return CallerEnrollmentProof{}, err
	}
	var proof CallerEnrollmentProof
	if err = c.request(ctx, http.MethodPost, path+"/proof", map[string]string{"signature": signature}, &proof); err != nil {
		return CallerEnrollmentProof{}, err
	}
	if err = validateEnrollmentProof(proof, enrollmentID); err != nil {
		return CallerEnrollmentProof{}, err
	}
	return proof, nil
}

func (c *CallerEnrollmentClient) request(ctx context.Context, method, path string, body any, output any) error {
	ctx, cancel := context.WithTimeout(ctx, c.defaultTimeout)
	defer cancel()
	var payload []byte
	var err error
	if body != nil {
		payload, err = json.Marshal(body)
		if err != nil {
			return err
		}
	}
	rel, err := url.Parse(path)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(
		ctx,
		method,
		c.baseURL.ResolveReference(rel).String(),
		bytes.NewReader(payload),
	)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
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
		return errors.New("Caller enrollment response exceeds 12 MiB")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		problem := Problem{Type: "about:blank", Title: "request_failed", Status: resp.StatusCode, Detail: fmt.Sprintf("Caller enrollment request failed with %d.", resp.StatusCode), Code: fmt.Sprintf("http_%d", resp.StatusCode), Retry: RetryNone}
		_ = json.Unmarshal(data, &problem)
		if problem.Status == 0 {
			problem.Status = resp.StatusCode
		}
		return &APIError{problem}
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	if err := decoder.Decode(output); err != nil {
		return fmt.Errorf("invalid Caller enrollment response: %w", err)
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("invalid Caller enrollment response: trailing JSON")
	}
	return nil
}

func validateEnrollmentChallenge(value CallerEnrollmentChallenge, enrollmentID string) error {
	fields := []string{value.EnrollmentID, value.Challenge, value.CallerKeyID, value.SigningKeyID, value.ProofMessage, value.ExpiresAt}
	for _, field := range fields {
		if !boundedEnrollmentString(field) {
			return errors.New("Caller enrollment returned an invalid successful response payload")
		}
	}
	if value.EnrollmentID != enrollmentID {
		return errors.New("Caller enrollment challenge does not match the requested enrollment")
	}
	if _, err := time.Parse(time.RFC3339, value.ExpiresAt); err != nil {
		return errors.New("Caller enrollment challenge has an invalid expiration timestamp")
	}
	return nil
}

func validateEnrollmentProof(value CallerEnrollmentProof, enrollmentID string) error {
	fields := []string{value.EnrollmentID, value.State, value.CallerKeyID, value.Fingerprint}
	for _, field := range fields {
		if !boundedEnrollmentString(field) {
			return errors.New("Caller enrollment returned an invalid successful response payload")
		}
	}
	if value.EnrollmentID != enrollmentID {
		return errors.New("Caller enrollment proof does not match the requested enrollment")
	}
	return nil
}

func validateEnrollmentSignature(signature string) error {
	if len(signature) != 86 {
		return errors.New("enrollment signer must return a canonical Ed25519 signature")
	}
	decoded, err := base64.RawURLEncoding.DecodeString(signature)
	if err != nil || len(decoded) != 64 || base64.RawURLEncoding.EncodeToString(decoded) != signature {
		return errors.New("enrollment signer must return a canonical Ed25519 signature")
	}
	return nil
}

func boundedEnrollmentString(value string) bool {
	return value != "" && len(value) <= maxEnrollmentFieldLength
}
