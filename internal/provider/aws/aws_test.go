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

func TestListAllPages(t *testing.T) {
	// Keyed by the token the client sends. Tokens need JSON escaping, and one
	// page is empty but not last.
	pages := map[string]struct {
		names []string
		next  string
	}{
		"":      {[]string{"a", "b"}, `t"1\`},
		`t"1\`:  {nil, "t2+/="},
		"t2+/=": {[]string{"c"}, ""},
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			MaxResults int
			NextToken  string
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		page, ok := pages[req.NextToken]
		if !ok || req.MaxResults != 100 {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		list := []map[string]any{}
		for _, n := range page.names {
			list = append(list, map[string]any{"Name": n})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"SecretList": list, "NextToken": page.next})
	}))
	defer srv.Close()

	p := NewWithBaseURL("us-east-1", "AKID", "secret", srv.URL)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	entries, err := p.List(ctx, "")
	if err != nil {
		t.Fatalf("List: %v", err)
	}

	var names []string
	for _, e := range entries {
		names = append(names, e.Name)
	}
	if got := strings.Join(names, ","); got != "a,b,c" {
		t.Errorf("names = %q, want %q", got, "a,b,c")
	}
}

func TestListPaginationErrors(t *testing.T) {
	cases := []struct {
		name       string
		secondPage func(w http.ResponseWriter)
		want       string
	}{
		{
			name: "later page fails",
			secondPage: func(w http.ResponseWriter) {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte("boom"))
			},
			want: "aws: listing secrets: status 500: boom",
		},
		{
			name: "token repeats",
			secondPage: func(w http.ResponseWriter) {
				_, _ = w.Write([]byte(`{"SecretList":[{"Name":"b"}],"NextToken":"same"}`))
			},
			want: "aws: listing secrets: repeated pagination token",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				if calls == 1 {
					_, _ = w.Write([]byte(`{"SecretList":[{"Name":"a"}],"NextToken":"same"}`))
					return
				}
				tc.secondPage(w)
			}))
			defer srv.Close()

			p := NewWithBaseURL("us-east-1", "AKID", "secret", srv.URL)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			entries, err := p.List(ctx, "")
			if err == nil || err.Error() != tc.want {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
			if entries != nil {
				t.Errorf("expected no entries, got %v", entries)
			}
		})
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
