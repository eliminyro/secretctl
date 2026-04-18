package provider

import (
	"context"
	"errors"
	"testing"
)

// stub implements Provider for testing.
type stub struct {
	name string
}

func (s *stub) Name() string                   { return s.name }
func (s *stub) Validate(context.Context) error { return nil }
func (s *stub) Fetch(context.Context, FetchRequest) (*Secret, error) {
	return nil, errors.New("not implemented")
}
func (s *stub) List(context.Context, string) ([]ListEntry, error) { return nil, nil }
func (s *stub) Rotate(context.Context, string) (*Secret, error) {
	return nil, errors.New("not implemented")
}
func (s *stub) Revoke(context.Context, string) error { return errors.New("not implemented") }
func (s *stub) CacheKey(req FetchRequest) string     { return req.Path + ":" + req.Field }

func TestRegistryRegisterAndGet(t *testing.T) {
	r := NewRegistry()

	p := &stub{name: "vault"}
	if err := r.Register(p); err != nil {
		t.Fatalf("register: %v", err)
	}

	got, ok := r.Get("vault")
	if !ok {
		t.Fatal("expected to find vault provider")
	}
	if got.Name() != "vault" {
		t.Errorf("expected vault, got %s", got.Name())
	}
}

func TestRegistryDuplicate(t *testing.T) {
	r := NewRegistry()
	_ = r.Register(&stub{name: "vault"})

	err := r.Register(&stub{name: "vault"})
	if err == nil {
		t.Error("expected error on duplicate register")
	}
}

func TestRegistryGetMissing(t *testing.T) {
	r := NewRegistry()

	_, ok := r.Get("nonexistent")
	if ok {
		t.Error("expected not found")
	}
}

func TestRegistryList(t *testing.T) {
	r := NewRegistry()
	_ = r.Register(&stub{name: "vault"})
	_ = r.Register(&stub{name: "gcp"})

	names := r.List()
	if len(names) != 2 {
		t.Errorf("expected 2 providers, got %d", len(names))
	}
}
