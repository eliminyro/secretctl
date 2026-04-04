// Package rotation provides a rules-based engine for rotating secrets via their
// providers and a scheduler that automatically rotates secrets approaching
// their expiry.
package rotation

import (
	"context"
	"fmt"
	"log"
	"time"

	"github.com/eliminyro/secretctl/internal/config"
	"github.com/eliminyro/secretctl/internal/provider"
	"github.com/eliminyro/secretctl/internal/store"
)

// Engine performs on-demand secret rotation using rules.
type Engine struct {
	store    store.Store
	registry *provider.Registry
	rules    map[string]config.RotationRule // keyed by rule name
}

// NewEngine creates a rotation engine with the given rules.
func NewEngine(s store.Store, reg *provider.Registry, rules ...config.RotationRule) *Engine {
	rm := make(map[string]config.RotationRule, len(rules))
	for _, r := range rules {
		rm[r.Name] = r
	}
	return &Engine{store: s, registry: reg, rules: rm}
}

// RotateSecret rotates a secret by name. If a rotation rule exists for the
// name, the rule's action is executed. Otherwise, the provider's default
// Rotate method is called (legacy path).
func (e *Engine) RotateSecret(ctx context.Context, name string) error {
	rec, err := e.store.Get(ctx, name)
	if err != nil {
		return fmt.Errorf("getting secret %q: %w", name, err)
	}

	prov, ok := e.registry.Get(rec.Provider)
	if !ok {
		return fmt.Errorf("provider %q not found for secret %q", rec.Provider, name)
	}

	var newSecret *provider.Secret

	if rule, hasRule := e.rules[name]; hasRule {
		newSecret, err = e.executeRule(ctx, prov, rule)
	} else {
		// Legacy: call provider's Rotate directly.
		newSecret, err = prov.Rotate(ctx, rec.Path)
	}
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

// RotateByRule rotates a secret using its rule name. The rule's provider and
// path are used to look up or create the secret record.
func (e *Engine) RotateByRule(ctx context.Context, ruleName string) error {
	rule, ok := e.rules[ruleName]
	if !ok {
		return fmt.Errorf("rotation rule %q not found", ruleName)
	}

	prov, provOK := e.registry.Get(rule.Provider)
	if !provOK {
		return fmt.Errorf("provider %q not found for rule %q", rule.Provider, ruleName)
	}

	newSecret, err := e.executeRule(ctx, prov, rule)
	if err != nil {
		return fmt.Errorf("rotating rule %q: %w", ruleName, err)
	}

	// Try to get existing record, create if not found.
	rec, err := e.store.Get(ctx, ruleName)
	if err != nil {
		// Create a new record.
		rec = &store.SecretRecord{
			Name:     ruleName,
			Provider: rule.Provider,
			Path:     rule.Path,
		}
	}

	rec.Value = []byte(newSecret.Value)
	if _, err := e.store.Put(ctx, rec, 0); err != nil {
		return fmt.Errorf("storing rotated %q: %w", ruleName, err)
	}

	if err := e.store.Touch(ctx, ruleName); err != nil {
		return fmt.Errorf("touching %q: %w", ruleName, err)
	}

	return nil
}

// HasRule returns whether a rule exists for the given name.
func (e *Engine) HasRule(name string) bool {
	_, ok := e.rules[name]
	return ok
}

func (e *Engine) executeRule(ctx context.Context, prov provider.Provider, rule config.RotationRule) (*provider.Secret, error) {
	action, err := GetAction(rule.Action)
	if err != nil {
		return nil, err
	}
	return action.Execute(ctx, prov, rule)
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
