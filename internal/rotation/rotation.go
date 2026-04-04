// Package rotation provides an engine for rotating secrets via their
// providers and a scheduler that automatically rotates secrets approaching
// their expiry.
package rotation

import (
	"context"
	"fmt"
	"log"
	"time"

	"github.com/eliminyro/secretctl/internal/provider"
	"github.com/eliminyro/secretctl/internal/store"
)

// Engine performs on-demand secret rotation.
type Engine struct {
	store    store.Store
	registry *provider.Registry
}

// NewEngine creates a rotation engine.
func NewEngine(s store.Store, reg *provider.Registry) *Engine {
	return &Engine{store: s, registry: reg}
}

// RotateSecret fetches the current secret from the store, calls the
// provider's Rotate method, updates the store with the new value, and
// touches the record to set RotatedAt.
func (e *Engine) RotateSecret(ctx context.Context, name string) error {
	rec, err := e.store.Get(ctx, name)
	if err != nil {
		return fmt.Errorf("getting secret %q: %w", name, err)
	}

	prov, ok := e.registry.Get(rec.Provider)
	if !ok {
		return fmt.Errorf("provider %q not found for secret %q", rec.Provider, name)
	}

	newSecret, err := prov.Rotate(ctx, rec.Path)
	if err != nil {
		return fmt.Errorf("rotating %q via %q: %w", name, rec.Provider, err)
	}

	rec.Value = []byte(newSecret.Value)
	if _, err := e.store.Put(ctx, rec, 0); err != nil {
		return fmt.Errorf("storing rotated %q: %w", name, err)
	}

	if err := e.store.Touch(ctx, name); err != nil {
		return fmt.Errorf("touching %q: %w", name, err)
	}

	return nil
}

// Scheduler periodically checks for secrets with approaching expiry and
// triggers rotation via the Engine.
type Scheduler struct {
	engine   *Engine
	store    store.Store
	interval time.Duration
	leadTime time.Duration // rotate secrets expiring within this duration
}

// NewScheduler creates a new rotation scheduler.
//
//   - interval: how often to check for expiring secrets
//   - leadTime: rotate secrets that expire within this duration from now
func NewScheduler(eng *Engine, s store.Store, interval, leadTime time.Duration) *Scheduler {
	return &Scheduler{
		engine:   eng,
		store:    s,
		interval: interval,
		leadTime: leadTime,
	}
}

// Run starts the scheduler loop. It blocks until ctx is cancelled.
func (s *Scheduler) Run(ctx context.Context) {
	ticker := time.NewTicker(s.interval)
	defer ticker.Stop()

	// Run once immediately before entering the loop.
	s.tick(ctx)

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.tick(ctx)
		}
	}
}

func (s *Scheduler) tick(ctx context.Context) {
	recs, err := s.store.List(ctx, store.ListFilter{})
	if err != nil {
		log.Printf("rotation scheduler: listing secrets: %v", err)
		return
	}

	now := time.Now()
	cutoff := now.Add(s.leadTime)

	for _, rec := range recs {
		if rec.ExpiresAt == nil {
			continue
		}
		if rec.ExpiresAt.After(cutoff) {
			continue
		}
		// Secret is expired or expiring within leadTime — rotate.
		if err := s.engine.RotateSecret(ctx, rec.Name); err != nil {
			log.Printf("rotation scheduler: rotating %q: %v", rec.Name, err)
		}
	}
}
