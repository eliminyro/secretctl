package aws

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/eliminyro/secretctl/internal/provider"
)

// fakeAWS sets up a test HTTP server that mimics AWS Secrets Manager endpoints.
func fakeAWS(t *testing.T) *httptest.Server {
	t.Helper()

	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		target := r.Header.Get("X-Amz-Target")

		switch target {
		case "secretsmanager.ListSecrets":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"SecretList": []map[string]any{
					{"Name": "prod/api-key"},
					{"Name": "prod/db-password"},
				},
			})

		case "secretsmanager.GetSecretValue":
			var req struct {
				SecretId string `json:"SecretId"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}

			switch req.SecretId {
			case "prod/api-key":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"Name":         "prod/api-key",
					"SecretString": "my-aws-secret",
					"VersionId":    "v1-abc-123",
				})
			case "prod/json-secret":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"Name":         "prod/json-secret",
					"SecretString": `{"username":"admin","password":"s3cret"}`,
					"VersionId":    "v2-def-456",
				})
			default:
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"__type":  "ResourceNotFoundException",
					"Message": "secret not found",
				})
			}

		case "secretsmanager.CreateSecret":
			var req struct {
				Name         string `json:"Name"`
				SecretString string `json:"SecretString"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Name":      req.Name,
				"ARN":       "arn:aws:secretsmanager:us-east-1:000000000000:secret:" + req.Name + "-AAAAAA",
				"VersionId": "create-v1",
			})

		case "secretsmanager.PutSecretValue":
			var req struct {
				SecretId     string `json:"SecretId"`
				SecretString string `json:"SecretString"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
			// Simulate not-found for a sentinel secret name.
			if req.SecretId == "prod/nonexistent" {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"__type":  "ResourceNotFoundException",
					"Message": "secret not found",
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Name":      req.SecretId,
				"VersionId": "put-v2",
			})

		case "secretsmanager.DeleteSecret":
			var req struct {
				SecretId                   string `json:"SecretId"`
				RecoveryWindowInDays       int    `json:"RecoveryWindowInDays"`
				ForceDeleteWithoutRecovery bool   `json:"ForceDeleteWithoutRecovery"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Name": req.SecretId,
				"ARN":  "arn:aws:secretsmanager:us-east-1:000000000000:secret:" + req.SecretId + "-AAAAAA",
			})

		default:
			http.Error(w, "unknown target: "+target, http.StatusBadRequest)
		}
	}))
}

func TestName(t *testing.T) {
	p := New("us-east-1", "AKID", "secret")
	if p.Name() != "aws" {
		t.Errorf("expected name=aws, got %s", p.Name())
	}
}

func TestValidateSuccess(t *testing.T) {
	srv := fakeAWS(t)
	defer srv.Close()

	p := NewWithBaseURL("us-east-1", "AKID", "secret", srv.URL)
	if err := p.Validate(context.Background()); err != nil {
		t.Fatalf("Validate: %v", err)
	}
}

func TestValidateEmptyCredentials(t *testing.T) {
	p := New("us-east-1", "", "")
	err := p.Validate(context.Background())
	if err == nil {
		t.Error("expected error for empty credentials")
	}
}

func TestValidateEmptyRegion(t *testing.T) {
	p := New("", "AKID", "secret")
	err := p.Validate(context.Background())
	if err == nil {
		t.Error("expected error for empty region")
	}
}

func TestFetchPlaintext(t *testing.T) {
	srv := fakeAWS(t)
	defer srv.Close()

	p := NewWithBaseURL("us-east-1", "AKID", "secret", srv.URL)
	secret, err := p.Fetch(context.Background(), provider.FetchRequest{Path: "prod/api-key"})
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}

	if secret.Value != "my-aws-secret" {
		t.Errorf("expected my-aws-secret, got %s", secret.Value)
	}
	if secret.Version != "v1-abc-123" {
		t.Errorf("expected version v1-abc-123, got %s", secret.Version)
	}
	if secret.Name != "prod/api-key" {
		t.Errorf("expected name prod/api-key, got %s", secret.Name)
	}
}

func TestFetchJSONField(t *testing.T) {
	srv := fakeAWS(t)
	defer srv.Close()

	p := NewWithBaseURL("us-east-1", "AKID", "secret", srv.URL)
	secret, err := p.Fetch(context.Background(), provider.FetchRequest{Path: "prod/json-secret", Field: "password"})
	if err != nil {
		t.Fatalf("Fetch field: %v", err)
	}

	if secret.Value != "s3cret" {
		t.Errorf("expected s3cret, got %s", secret.Value)
	}
}

func TestFetchJSONMissingField(t *testing.T) {
	srv := fakeAWS(t)
	defer srv.Close()

	p := NewWithBaseURL("us-east-1", "AKID", "secret", srv.URL)
	_, err := p.Fetch(context.Background(), provider.FetchRequest{Path: "prod/json-secret", Field: "nonexistent"})
	if err == nil {
		t.Error("expected error for missing field")
	}
}

func TestFetchFieldFromNonJSON(t *testing.T) {
	srv := fakeAWS(t)
	defer srv.Close()

	p := NewWithBaseURL("us-east-1", "AKID", "secret", srv.URL)
	_, err := p.Fetch(context.Background(), provider.FetchRequest{Path: "prod/api-key", Field: "somefield"})
	if err == nil {
		t.Error("expected error for field extraction from non-JSON secret")
	}
}

func TestFetchNonexistent(t *testing.T) {
	srv := fakeAWS(t)
	defer srv.Close()

	p := NewWithBaseURL("us-east-1", "AKID", "secret", srv.URL)
	_, err := p.Fetch(context.Background(), provider.FetchRequest{Path: "nonexistent"})
	if err == nil {
		t.Error("expected error for nonexistent secret")
	}
}

func TestFetchEmptyName(t *testing.T) {
	p := New("us-east-1", "AKID", "secret")
	_, err := p.Fetch(context.Background(), provider.FetchRequest{})
	if err == nil {
		t.Error("expected error for empty secret name")
	}
}

func TestList(t *testing.T) {
	srv := fakeAWS(t)
	defer srv.Close()

	p := NewWithBaseURL("us-east-1", "AKID", "secret", srv.URL)
	entries, err := p.List(context.Background(), "")
	if err != nil {
		t.Fatalf("List: %v", err)
	}

	if len(entries) != 2 {
		t.Fatalf("expected 2 entries, got %d", len(entries))
	}

	names := map[string]bool{}
	for _, e := range entries {
		names[e.Name] = true
	}
	if !names["prod/api-key"] || !names["prod/db-password"] {
		t.Errorf("expected prod/api-key and prod/db-password, got %v", names)
	}
}

func TestListBadJSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("not json"))
	}))
	defer srv.Close()

	p := NewWithBaseURL("us-east-1", "AKID", "secret", srv.URL)
	_, err := p.List(context.Background(), "")
	if err == nil {
		t.Error("expected error for bad JSON in list response")
	}
}

func TestRotateNotImplemented(t *testing.T) {
	p := New("us-east-1", "AKID", "secret")
	_, err := p.Rotate(context.Background(), "secret")
	if err == nil {
		t.Error("expected not-implemented error for Rotate")
	}
}

func TestRevokeNotImplemented(t *testing.T) {
	p := New("us-east-1", "AKID", "secret")
	err := p.Revoke(context.Background(), "secret")
	if err == nil {
		t.Error("expected not-implemented error for Revoke")
	}
}

func TestFetchBadJSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("not json"))
	}))
	defer srv.Close()

	p := NewWithBaseURL("us-east-1", "AKID", "secret", srv.URL)
	_, err := p.Fetch(context.Background(), provider.FetchRequest{Path: "secret"})
	if err == nil {
		t.Error("expected error for bad JSON response")
	}
}

func TestFetchCancelledContext(t *testing.T) {
	srv := fakeAWS(t)
	defer srv.Close()

	p := NewWithBaseURL("us-east-1", "AKID", "secret", srv.URL)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := p.Fetch(ctx, provider.FetchRequest{Path: "prod/api-key"})
	if err == nil {
		t.Error("expected error for cancelled context")
	}
}

func TestSignRequest(t *testing.T) {
	// Verify that signRequest doesn't panic and produces an Authorization header
	p := New("us-east-1", "AKID", "secret-key")
	req, _ := http.NewRequest("POST", "https://secretsmanager.us-east-1.amazonaws.com", nil)
	req.Header.Set("Content-Type", "application/x-amz-json-1.1")
	req.Header.Set("X-Amz-Target", "secretsmanager.ListSecrets")
	req.Header.Set("X-Amz-Date", "20260101T000000Z")
	req.Header.Set("Host", "secretsmanager.us-east-1.amazonaws.com")

	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	p.signRequest(req, "{}", now)

	auth := req.Header.Get("Authorization")
	if auth == "" {
		t.Error("expected Authorization header to be set")
	}
	if !strings.Contains(auth, "AWS4-HMAC-SHA256") {
		t.Errorf("expected AWS4-HMAC-SHA256 in Authorization, got %s", auth)
	}
	if !strings.Contains(auth, "AKID") {
		t.Errorf("expected access key ID in Authorization, got %s", auth)
	}
}

func TestEndpoint(t *testing.T) {
	p := New("us-west-2", "AKID", "secret")
	expected := "https://secretsmanager.us-west-2.amazonaws.com"
	if p.endpoint() != expected {
		t.Errorf("expected %s, got %s", expected, p.endpoint())
	}

	p2 := NewWithBaseURL("us-east-1", "AKID", "secret", "http://localhost:8080")
	if p2.endpoint() != "http://localhost:8080" {
		t.Errorf("expected http://localhost:8080, got %s", p2.endpoint())
	}
}

func TestValidateUnreachable(t *testing.T) {
	p := NewWithBaseURL("us-east-1", "AKID", "secret", "http://127.0.0.1:1")
	err := p.Validate(context.Background())
	if err == nil {
		t.Error("expected error for unreachable endpoint")
	}
}

// --- Put tests ---

func TestPut_ExistingSecret_UsesPutSecretValue(t *testing.T) {
	// The fake's PutSecretValue handler returns VersionId="put-v2" for any
	// existing secret. prod/api-key exists; no fallback to CreateSecret.
	srv := fakeAWS(t)
	defer srv.Close()
	p := NewWithBaseURL("us-east-1", "AKID", "secret", srv.URL)
	sec, err := p.Put(context.Background(), provider.PutRequest{
		Path:  "prod/api-key",
		Value: []byte("new-value"),
	})
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	if sec.Version != "put-v2" {
		t.Errorf("version = %q want put-v2", sec.Version)
	}
	if sec.Name != "prod/api-key" {
		t.Errorf("name = %q want prod/api-key", sec.Name)
	}
}

func TestPut_NotFound_FallsBackToCreate(t *testing.T) {
	srv := fakeAWS(t)
	defer srv.Close()
	p := NewWithBaseURL("us-east-1", "AKID", "secret", srv.URL)
	sec, err := p.Put(context.Background(), provider.PutRequest{
		Path:  "prod/nonexistent",
		Value: []byte("first-value"),
	})
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	if sec.Version != "create-v1" {
		t.Errorf("version = %q want create-v1 (Create path)", sec.Version)
	}
}

func TestPut_FieldsJSONEncoded(t *testing.T) {
	// Intercept the PutSecretValue body to confirm SecretString is JSON.
	var captured string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			SecretId     string `json:"SecretId"`
			SecretString string `json:"SecretString"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		captured = req.SecretString
		_ = json.NewEncoder(w).Encode(map[string]any{"Name": req.SecretId, "VersionId": "v"})
	}))
	defer srv.Close()
	p := NewWithBaseURL("us-east-1", "AKID", "secret", srv.URL)
	_, err := p.Put(context.Background(), provider.PutRequest{
		Path:    "prod/api-key",
		Payload: map[string]string{"user": "alice", "pwd": "p"},
	})
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	var got map[string]string
	if jerr := json.Unmarshal([]byte(captured), &got); jerr != nil {
		t.Fatalf("SecretString should be JSON: %v (raw=%q)", jerr, captured)
	}
	if got["user"] != "alice" || got["pwd"] != "p" {
		t.Errorf("payload mismatch: %v", got)
	}
}

func TestPut_ValueAndFieldsRejected(t *testing.T) {
	srv := fakeAWS(t)
	defer srv.Close()
	p := NewWithBaseURL("us-east-1", "AKID", "secret", srv.URL)
	_, err := p.Put(context.Background(), provider.PutRequest{
		Path:    "n",
		Value:   []byte("v"),
		Payload: map[string]string{"k": "v"},
	})
	if err == nil {
		t.Fatal("expected error when both Value and Payload set")
	}
}

func TestPut_EmptyPayload(t *testing.T) {
	srv := fakeAWS(t)
	defer srv.Close()
	p := NewWithBaseURL("us-east-1", "AKID", "secret", srv.URL)
	_, err := p.Put(context.Background(), provider.PutRequest{Path: "n"})
	if err == nil {
		t.Fatal("expected error for empty payload")
	}
}

func TestPut_EmptyName(t *testing.T) {
	srv := fakeAWS(t)
	defer srv.Close()
	p := NewWithBaseURL("us-east-1", "AKID", "secret", srv.URL)
	_, err := p.Put(context.Background(), provider.PutRequest{Value: []byte("v")})
	if err == nil {
		t.Fatal("expected error for empty secret name")
	}
}

// --- Patch tests ---

func TestPatch_SetsAndRemovesKeys(t *testing.T) {
	var captured string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Header.Get("X-Amz-Target") {
		case "secretsmanager.GetSecretValue":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Name":         "n",
				"SecretString": `{"keep":"k1","gone":"g1","change":"old"}`,
				"VersionId":    "v1",
			})
		case "secretsmanager.PutSecretValue":
			var req struct {
				SecretId     string `json:"SecretId"`
				SecretString string `json:"SecretString"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			captured = req.SecretString
			_ = json.NewEncoder(w).Encode(map[string]any{"Name": req.SecretId, "VersionId": "v2"})
		default:
			http.Error(w, "unknown target", http.StatusBadRequest)
		}
	}))
	defer srv.Close()

	p := NewWithBaseURL("us-east-1", "AKID", "secret", srv.URL)
	newVal := "new"
	addedVal := "a"
	sec, err := p.Patch(context.Background(), provider.PatchRequest{
		Path: "n",
		Updates: map[string]*string{
			"change": &newVal,
			"added":  &addedVal,
			"gone":   nil,
		},
	})
	if err != nil {
		t.Fatalf("Patch: %v", err)
	}
	if sec.Version != "v2" {
		t.Errorf("version = %q want v2", sec.Version)
	}
	var got map[string]any
	if jerr := json.Unmarshal([]byte(captured), &got); jerr != nil {
		t.Fatalf("merged payload should be JSON: %v", jerr)
	}
	if got["keep"] != "k1" {
		t.Errorf("keep = %v", got["keep"])
	}
	if got["change"] != "new" {
		t.Errorf("change = %v", got["change"])
	}
	if got["added"] != "a" {
		t.Errorf("added = %v", got["added"])
	}
	if _, present := got["gone"]; present {
		t.Errorf("gone should be removed, got %v", got)
	}
}

func TestPatch_NonJSONExistingPayload(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"Name":         "n",
			"SecretString": "not json",
			"VersionId":    "v1",
		})
	}))
	defer srv.Close()
	p := NewWithBaseURL("us-east-1", "AKID", "secret", srv.URL)
	val := "v"
	_, err := p.Patch(context.Background(), provider.PatchRequest{
		Path:    "n",
		Updates: map[string]*string{"k": &val},
	})
	if err == nil {
		t.Fatal("expected error when existing payload is not JSON")
	}
}

func TestPatch_EmptyUpdates(t *testing.T) {
	srv := fakeAWS(t)
	defer srv.Close()
	p := NewWithBaseURL("us-east-1", "AKID", "secret", srv.URL)
	_, err := p.Patch(context.Background(), provider.PatchRequest{Path: "n", Updates: map[string]*string{}})
	if err == nil {
		t.Fatal("expected error for empty Updates")
	}
}

// --- Delete tests ---

func TestDelete_SoftDefault(t *testing.T) {
	var captured map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&captured)
		_ = json.NewEncoder(w).Encode(map[string]any{"Name": "n"})
	}))
	defer srv.Close()
	p := NewWithBaseURL("us-east-1", "AKID", "secret", srv.URL)
	if err := p.Delete(context.Background(), provider.DeleteRequest{Path: "n"}); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if captured["ForceDeleteWithoutRecovery"] == true {
		t.Errorf("default delete should not be forced: %v", captured)
	}
	if rw, ok := captured["RecoveryWindowInDays"].(float64); !ok || rw != float64(awsRecoveryWindowDays) {
		t.Errorf("RecoveryWindowInDays = %v, want %d", captured["RecoveryWindowInDays"], awsRecoveryWindowDays)
	}
}

func TestDelete_Permanent(t *testing.T) {
	var captured map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&captured)
		_ = json.NewEncoder(w).Encode(map[string]any{"Name": "n"})
	}))
	defer srv.Close()
	p := NewWithBaseURL("us-east-1", "AKID", "secret", srv.URL)
	if err := p.Delete(context.Background(), provider.DeleteRequest{Path: "n", Permanent: true}); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if captured["ForceDeleteWithoutRecovery"] != true {
		t.Errorf("Permanent should set ForceDeleteWithoutRecovery=true: %v", captured)
	}
}

func TestDelete_VersionAll(t *testing.T) {
	var captured map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&captured)
		_ = json.NewEncoder(w).Encode(map[string]any{"Name": "n"})
	}))
	defer srv.Close()
	p := NewWithBaseURL("us-east-1", "AKID", "secret", srv.URL)
	if err := p.Delete(context.Background(), provider.DeleteRequest{Path: "n", Version: "all"}); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if captured["ForceDeleteWithoutRecovery"] != true {
		t.Errorf("--version all should force: %v", captured)
	}
}

func TestDelete_RejectsPerVersion(t *testing.T) {
	srv := fakeAWS(t)
	defer srv.Close()
	p := NewWithBaseURL("us-east-1", "AKID", "secret", srv.URL)
	err := p.Delete(context.Background(), provider.DeleteRequest{Path: "n", Version: "3"})
	if err == nil {
		t.Fatal("expected error for per-version delete")
	}
	if !strings.Contains(err.Error(), "per-version delete not supported") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestDelete_EmptyName(t *testing.T) {
	srv := fakeAWS(t)
	defer srv.Close()
	p := NewWithBaseURL("us-east-1", "AKID", "secret", srv.URL)
	err := p.Delete(context.Background(), provider.DeleteRequest{})
	if err == nil {
		t.Fatal("expected error for empty secret name")
	}
}

// --- Supports + Writer guard ---

func TestAWSSupports(t *testing.T) {
	p := New("us-east-1", "AKID", "secret")
	tests := []struct {
		verb string
		want bool
	}{
		{"put", true},
		{"patch", true},
		{"delete", true},
		{"rotate", false},
		{"", false},
	}
	for _, tc := range tests {
		if got := p.Supports(tc.verb); got != tc.want {
			t.Errorf("Supports(%q) = %v, want %v", tc.verb, got, tc.want)
		}
	}
}

func TestAWSImplementsWriter(t *testing.T) {
	var _ provider.Writer = (*Provider)(nil)
}

// guard against unused time import when test file shrinks
var _ = time.Now
