package provider

import (
	"context"
	"errors"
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

	// Rotate rotates the secret at the given path and returns the new value.
	Rotate(ctx context.Context, path string) (*Secret, error)

	// Revoke invalidates the secret at the given path.
	Revoke(ctx context.Context, path string) error

	// CacheKey returns a deterministic key string for the given FetchRequest.
	// Used by the cache wrapper to deduplicate identical fetches.
	CacheKey(req FetchRequest) string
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

// ErrNotSupported indicates a verb that the provider cannot perform.
// Detect with errors.Is(err, ErrNotSupported).
var ErrNotSupported = errors.New("operation not supported by provider")

// ErrAuth indicates an authentication or authorization failure.
// Providers should wrap auth-related backend errors with this sentinel.
var ErrAuth = errors.New("authentication or authorization failed")

// PutRequest carries fields needed for a full-overwrite write.
// Payload (KV-shaped) and Value (opaque blob) are mutually exclusive;
// each provider documents which it accepts.
type PutRequest struct {
	Path    string
	Payload map[string]string // KV-shaped backends (Vault, K8s)
	Value   []byte            // opaque-blob backends (GitHub Actions, GCP, AWS, GitLab var value)
	Meta    map[string]string

	Project   string // GCP
	Region    string // AWS
	Namespace string // K8s
}

// PatchRequest carries partial updates. A nil pointer in Updates means
// "remove this key"; a non-nil pointer means "set to this value".
type PatchRequest struct {
	Path    string
	Updates map[string]*string
	Meta    map[string]string

	Project, Region, Namespace string
}

// DeleteRequest targets a deletion. Version == "" or "latest" means latest;
// "all" means the entire secret resource; "N" means version N.
type DeleteRequest struct {
	Path      string
	Version   string
	Permanent bool

	Project, Region, Namespace string
}

// Writer is the optional write surface. A provider opts in by implementing
// all four methods. Supports lets the engine probe per-verb support without
// performing a round-trip.
type Writer interface {
	Put(ctx context.Context, req PutRequest) (*Secret, error)
	Patch(ctx context.Context, req PatchRequest) (*Secret, error)
	Delete(ctx context.Context, req DeleteRequest) error
	Supports(verb string) bool
}

// Capabilities is a derived snapshot of what a provider can do.
type Capabilities struct {
	CanRead   bool
	CanPut    bool
	CanPatch  bool
	CanDelete bool
}

// CapabilitiesOf inspects p and returns the verbs it supports.
// All providers can read (Capabilities.CanRead is always true).
// Write verbs require implementing Writer AND Supports(verb) returning true.
func CapabilitiesOf(p Provider) Capabilities {
	c := Capabilities{CanRead: true}
	w, ok := p.(Writer)
	if !ok {
		return c
	}
	c.CanPut = w.Supports("put")
	c.CanPatch = w.Supports("patch")
	c.CanDelete = w.Supports("delete")
	return c
}
