package provider_test

import (
	"context"
	"testing"

	"github.com/eliminyro/secretctl/internal/provider"
)

// readOnlyStub satisfies Provider but NOT Writer.
type readOnlyStub struct{}

func (readOnlyStub) Name() string                   { return "ro" }
func (readOnlyStub) Validate(context.Context) error { return nil }
func (readOnlyStub) Fetch(context.Context, provider.FetchRequest) (*provider.Secret, error) {
	return nil, nil
}
func (readOnlyStub) List(context.Context, string) ([]provider.ListEntry, error) { return nil, nil }
func (readOnlyStub) Rotate(context.Context, string) (*provider.Secret, error)   { return nil, nil }
func (readOnlyStub) Revoke(context.Context, string) error                       { return nil }
func (readOnlyStub) CacheKey(provider.FetchRequest) string                      { return "" }

// fullWriterStub implements Writer and supports every verb.
type fullWriterStub struct{ readOnlyStub }

func (fullWriterStub) Name() string { return "full" }
func (fullWriterStub) Put(context.Context, provider.PutRequest) (*provider.Secret, error) {
	return nil, nil
}
func (fullWriterStub) Patch(context.Context, provider.PatchRequest) (*provider.Secret, error) {
	return nil, nil
}
func (fullWriterStub) Delete(context.Context, provider.DeleteRequest) error { return nil }
func (fullWriterStub) Supports(verb string) bool                            { return true }

// partialWriterStub implements Writer but only supports "put".
type partialWriterStub struct{ readOnlyStub }

func (partialWriterStub) Name() string { return "partial" }
func (partialWriterStub) Put(context.Context, provider.PutRequest) (*provider.Secret, error) {
	return nil, nil
}
func (partialWriterStub) Patch(context.Context, provider.PatchRequest) (*provider.Secret, error) {
	return nil, provider.ErrNotSupported
}
func (partialWriterStub) Delete(context.Context, provider.DeleteRequest) error {
	return provider.ErrNotSupported
}
func (partialWriterStub) Supports(verb string) bool { return verb == "put" }

func TestCapabilitiesOf(t *testing.T) {
	tests := []struct {
		name string
		p    provider.Provider
		want provider.Capabilities
	}{
		{"read-only", readOnlyStub{}, provider.Capabilities{CanRead: true}},
		{"full-writer", fullWriterStub{}, provider.Capabilities{CanRead: true, CanPut: true, CanPatch: true, CanDelete: true}},
		{"partial-writer", partialWriterStub{}, provider.Capabilities{CanRead: true, CanPut: true}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := provider.CapabilitiesOf(tc.p)
			if got != tc.want {
				t.Fatalf("got %+v want %+v", got, tc.want)
			}
		})
	}
}
