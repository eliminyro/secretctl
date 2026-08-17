package cmd

import (
	"context"
	"strings"
	"testing"

	"github.com/eliminyro/secretctl/internal/provider"
	"github.com/eliminyro/secretctl/internal/template"
)

// {{secret:...}} read from the local store, which no longer exists. It must
// fail with an error that points at the provider syntax instead.
func TestResolveRefSecretIsUnsupported(t *testing.T) {
	_, err := resolveRef(context.Background(), provider.NewRegistry(),
		template.Ref{Type: template.RefSecret, Name: "foo"})
	if err == nil {
		t.Fatal("expected {{secret:...}} to be rejected")
	}
	if !strings.Contains(err.Error(), "vault:") {
		t.Errorf("error should point at the provider syntax, got: %v", err)
	}
}

func TestResolveRefUnknownType(t *testing.T) {
	_, err := resolveRef(context.Background(), provider.NewRegistry(),
		template.Ref{Type: "nonsense"})
	if err == nil {
		t.Fatal("expected an error for an unknown ref type")
	}
}

func TestResolveRefUnconfiguredProvider(t *testing.T) {
	reg := provider.NewRegistry() // empty: no vault, no gcp

	for _, tc := range []struct {
		name string
		ref  template.Ref
	}{
		{name: "vault", ref: template.Ref{Type: template.RefVault, Mount: "m", Path: "p", Field: "f"}},
		{name: "gcp", ref: template.Ref{Type: template.RefGCP, Project: "proj", Secret: "s"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := resolveRef(context.Background(), reg, tc.ref); err == nil {
				t.Errorf("expected an error when the %s provider is not configured", tc.name)
			}
		})
	}
}
