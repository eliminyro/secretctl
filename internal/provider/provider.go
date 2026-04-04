package provider

import (
	"context"
	"fmt"
	"sync"
)

// Secret represents a fetched secret value.
type Secret struct {
	Name    string
	Value   string
	Version string
	Meta    map[string]string
}

// ListEntry represents a secret or path in a listing.
type ListEntry struct {
	Name  string
	IsDir bool
	Meta  map[string]string
}

// Provider is the interface all secret providers must implement.
type Provider interface {
	// Name returns the provider's unique identifier.
	Name() string

	// Validate checks whether the provider is configured and reachable.
	Validate(ctx context.Context) error

	// Fetch retrieves a single secret by path.
	Fetch(ctx context.Context, path string, field string) (*Secret, error)

	// List lists secrets or paths at the given prefix.
	List(ctx context.Context, path string) ([]ListEntry, error)

	// Rotate rotates the secret at the given path and returns the new value.
	Rotate(ctx context.Context, path string) (*Secret, error)

	// Revoke invalidates the secret at the given path.
	Revoke(ctx context.Context, path string) error
}

// Registry holds all registered providers.
type Registry struct {
	mu        sync.RWMutex
	providers map[string]Provider
}

// NewRegistry creates an empty provider registry.
func NewRegistry() *Registry {
	return &Registry{
		providers: make(map[string]Provider),
	}
}

// Register adds a provider to the registry.
func (r *Registry) Register(p Provider) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	name := p.Name()
	if _, exists := r.providers[name]; exists {
		return fmt.Errorf("provider %q already registered", name)
	}
	r.providers[name] = p
	return nil
}

// Get returns a provider by name.
func (r *Registry) Get(name string) (Provider, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	p, ok := r.providers[name]
	return p, ok
}

// List returns all registered provider names.
func (r *Registry) List() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()

	names := make([]string, 0, len(r.providers))
	for name := range r.providers {
		names = append(names, name)
	}
	return names
}
