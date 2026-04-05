// Package syncstore wraps a local and remote store.Store, pushing writes to
// the remote on every mutation. Remote failures are logged but never fail the
// operation — the local store is the source of truth.
package syncstore

import (
	"context"
	"log/slog"

	"github.com/eliminyro/secretctl/internal/store"
)

// Store wraps a local store with push-on-write sync to a remote store.
type Store struct {
	local  store.Store
	remote store.Store
	logger *slog.Logger
}

// New creates a new sync store wrapping local and remote.
func New(local, remote store.Store, logger *slog.Logger) *Store {
	return &Store{
		local:  local,
		remote: remote,
		logger: logger,
	}
}

func (s *Store) Put(ctx context.Context, rec *store.SecretRecord, expectedVersion int) (int, error) {
	version, err := s.local.Put(ctx, rec, expectedVersion)
	if err != nil {
		return 0, err
	}

	if _, err := s.remote.Put(ctx, rec, 0); err != nil {
		s.logger.WarnContext(ctx, "remote put failed",
			"secret", rec.Name, "error", err)
	}

	return version, nil
}

func (s *Store) Get(ctx context.Context, name string) (*store.SecretRecord, error) {
	return s.local.Get(ctx, name)
}

func (s *Store) Delete(ctx context.Context, name string) error {
	if err := s.local.Delete(ctx, name); err != nil {
		return err
	}

	if err := s.remote.Delete(ctx, name); err != nil {
		s.logger.WarnContext(ctx, "remote delete failed",
			"secret", name, "error", err)
	}

	return nil
}

func (s *Store) List(ctx context.Context, filter store.ListFilter) ([]*store.SecretRecord, error) {
	return s.local.List(ctx, filter)
}

func (s *Store) History(ctx context.Context, name string) ([]store.VersionEntry, error) {
	return s.local.History(ctx, name)
}

func (s *Store) Touch(ctx context.Context, name string) error {
	if err := s.local.Touch(ctx, name); err != nil {
		return err
	}

	if err := s.remote.Touch(ctx, name); err != nil {
		s.logger.WarnContext(ctx, "remote touch failed",
			"secret", name, "error", err)
	}

	return nil
}

func (s *Store) Close() error {
	return s.local.Close()
}
