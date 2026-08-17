package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/eliminyro/secretctl/internal/provider"
)

// fetchingStub returns a canned value and records the request it was given.
type fetchingStub struct {
	stubReader
	got     provider.FetchRequest
	fetchFn func(provider.FetchRequest) (*provider.Secret, error)
}

func (f *fetchingStub) Fetch(_ context.Context, req provider.FetchRequest) (*provider.Secret, error) {
	f.got = req
	if f.fetchFn != nil {
		return f.fetchFn(req)
	}
	return &provider.Secret{Value: "stub-value"}, nil
}

func newFetchingStub(t *testing.T, name string, fn func(provider.FetchRequest) (*provider.Secret, error)) *fetchingStub {
	t.Helper()
	stub := &fetchingStub{stubReader: stubReader{name: name}, fetchFn: fn}
	registerStub(t, stub)
	return stub
}

// runGetCmd invokes get with args, returning stdout and any error.
func runGetCmd(t *testing.T, args ...string) (string, error) {
	t.Helper()
	old := getFormat
	t.Cleanup(func() { getFormat = old })

	var out bytes.Buffer
	getCmd.SetOut(&out)
	getCmd.SetErr(&out)
	t.Cleanup(func() { getCmd.SetOut(nil); getCmd.SetErr(nil) })

	err := runGet(getCmd, args)
	return out.String(), err
}

func TestGetCmd_Registration(t *testing.T) {
	for _, c := range rootCmd.Commands() {
		if strings.HasPrefix(c.Use, "get ") {
			return
		}
	}
	t.Fatal("get command not registered on root")
}

func TestGet_ResolvesVaultRef(t *testing.T) {
	stub := newFetchingStub(t, "vault", func(provider.FetchRequest) (*provider.Secret, error) {
		return &provider.Secret{Value: "hunter2"}, nil
	})
	getFormat = "text"

	out, err := runGetCmd(t, "vault:ansible@common:api_key")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if strings.TrimSpace(out) != "hunter2" {
		t.Errorf("output = %q, want hunter2", strings.TrimSpace(out))
	}
	if stub.got.Path != "ansible@common" || stub.got.Field != "api_key" {
		t.Errorf("provider got path=%q field=%q, want ansible@common / api_key", stub.got.Path, stub.got.Field)
	}
}

func TestGet_ResolvesGCPRef(t *testing.T) {
	stub := newFetchingStub(t, "gcp", func(provider.FetchRequest) (*provider.Secret, error) {
		return &provider.Secret{Value: "gcp-value"}, nil
	})
	getFormat = "text"

	out, err := runGetCmd(t, "gcp:my-project/my-secret")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if strings.TrimSpace(out) != "gcp-value" {
		t.Errorf("output = %q, want gcp-value", strings.TrimSpace(out))
	}
	if stub.got.Project != "my-project" {
		t.Errorf("provider got project=%q, want my-project", stub.got.Project)
	}
}

func TestGet_JSONFormat(t *testing.T) {
	newFetchingStub(t, "vault", func(provider.FetchRequest) (*provider.Secret, error) {
		return &provider.Secret{Value: "hunter2"}, nil
	})
	getFormat = "json"

	out, err := runGetCmd(t, "vault:ansible@common:api_key")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	var got map[string]string
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("output is not JSON: %v (%s)", err, out)
	}
	if got["value"] != "hunter2" || got["ref"] != "vault:ansible@common:api_key" {
		t.Errorf("got %+v", got)
	}
}

func TestGet_RejectsMalformedRef(t *testing.T) {
	newFetchingStub(t, "vault", nil)
	getFormat = "text"

	for _, ref := range []string{"", "not-a-ref", "::::"} {
		if _, err := runGetCmd(t, ref); err == nil {
			t.Errorf("ref %q: expected an error", ref)
		}
	}
}

func TestGet_PropagatesProviderError(t *testing.T) {
	newFetchingStub(t, "vault", func(provider.FetchRequest) (*provider.Secret, error) {
		return nil, context.DeadlineExceeded
	})
	getFormat = "text"

	if _, err := runGetCmd(t, "vault:ansible@common:api_key"); err == nil {
		t.Fatal("expected the provider error to surface")
	}
}

// The store is gone; get must never reach for one.
func TestGet_HasNoLocalFlag(t *testing.T) {
	if getCmd.Flags().Lookup("local") != nil {
		t.Error("get still exposes --local; the local store no longer exists")
	}
	if getCmd.Flags().Lookup("field") != nil {
		t.Error("get still exposes --field; the field is part of the ref now")
	}
}
