package cmd

import (
	"context"
	"errors"
	"fmt"

	"github.com/eliminyro/secretctl/internal/provider"
)

// testProviderRegistry, when non-nil, replaces the registry returned by loadProviders().
// Tests set this via newStubWriter(); it MUST stay nil in production.
var testProviderRegistry *provider.Registry

// writerBinding holds the resolved provider name, path, and Writer for one write op.
type writerBinding struct {
	Provider string
	Path     string
	Writer   provider.Writer
}

// resolveWriter looks up the provider+path for a secret name and returns a Writer.
//
// Routing:
//   - providerFlag != "": flag-override branch. pathFlag is also required.
//     Use this for new secrets (no store entry yet).
//   - both flags empty: store-binding branch. The name MUST already exist
//     in the local store with a Provider/Path binding. Use this for
//     verbs that mutate an existing secret (patch, delete).
//
// Returns errors wrapping provider.ErrNotSupported when the named provider
// exists in the registry but does not implement provider.Writer.
func resolveWriter(ctx context.Context, name, providerFlag, pathFlag string) (*writerBinding, error) {
	var pName, path string

	switch {
	case providerFlag != "":
		if pathFlag == "" {
			return nil, errors.New("--path is required when --provider is set")
		}
		pName = providerFlag
		path = pathFlag
	default:
		st, err := loadStoreForCmd()
		if err != nil {
			return nil, fmt.Errorf("loading store: %w", err)
		}
		defer func() { _ = st.Close() }()

		rec, err := st.Get(ctx, name)
		if err != nil {
			return nil, fmt.Errorf("no binding for %q (use --provider and --path for new names): %w", name, err)
		}
		pName = rec.Provider
		path = rec.Path
	}

	reg := testProviderRegistry
	if reg == nil {
		var err error
		reg, err = loadProviders()
		if err != nil {
			return nil, fmt.Errorf("loading providers: %w", err)
		}
	}

	p, ok := reg.Get(pName)
	if !ok {
		return nil, fmt.Errorf("provider %q not registered", pName)
	}

	w, ok := p.(provider.Writer)
	if !ok {
		return nil, fmt.Errorf("provider %q: %w", pName, provider.ErrNotSupported)
	}

	return &writerBinding{Provider: pName, Path: path, Writer: w}, nil
}
