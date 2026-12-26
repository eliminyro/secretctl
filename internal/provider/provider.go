package provider

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/eliminyro/secretctl/internal/memguard"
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

// FetchRequest contains all fields a provider may need to fetch a secret.
// Each provider uses the fields relevant to it and ignores the rest.
type FetchRequest struct {
	// Common
	Path  string // provider-specific path (vault: "mount@path", k8s: "name", github: "repo/secret")
	Field string // optional field within a JSON/KV secret

	// GCP
	Project string // GCP project ID
	Version string // secret version ("latest", "3", etc.)

	// AWS
	Region string // AWS region

	// K8s
	Namespace string // Kubernetes namespace
}

// Provider is the interface all secret providers must implement.
type Provider interface {
	// Name returns the provider's unique identifier.
	Name() string

	// Validate checks whether the provider is configured and reachable.
	Validate(ctx context.Context) error

	// Fetch retrieves a single secret.
	Fetch(ctx context.Context, req FetchRequest) (*Secret, error)

	// List lists secrets or paths at the given prefix.
	List(ctx context.Context, path string) ([]ListEntry, error)
}

// PutRequest asks a Writer to store one value. Value stays in protected memory.
type PutRequest struct {
	Path    string // same meaning as FetchRequest.Path
	Field   string // vault: field to set (required)
	Project string // gcp: project ID

	Value     *memguard.SecureBytes
	Overwrite bool // replace an existing value
	Create    bool // gcp: create the secret when it does not exist
	DryRun    bool // check and report, write nothing
}

// DeleteRequest asks a Writer to remove a field, version or secret.
type DeleteRequest struct {
	Path    string
	Field   string // vault: remove only this field
	Project string // gcp: project ID
	Version string // gcp: version to disable or destroy

	Force   bool // required for removals that are hard to undo
	Destroy bool // gcp: destroy the version instead of disabling it
	DryRun  bool
}

// WriteResult describes what a write did. It never carries a secret value.
type WriteResult struct {
	Action  string // e.g. "create", "overwrite", "soft-delete"
	Version string // resulting or affected version, when known
	Detail  string // counts such as "fields=3"
	DryRun  bool   // nothing was written
}

// Writer is implemented by providers that can change secrets.
type Writer interface {
	Put(ctx context.Context, req PutRequest) (*WriteResult, error)
	Delete(ctx context.Context, req DeleteRequest) (*WriteResult, error)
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

// ErrAuth indicates an authentication or authorization failure.
// Providers wrap auth-related backend errors with this sentinel.
var ErrAuth = errors.New("authentication or authorization failed")
