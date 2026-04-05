package encstore

import (
	"context"
	"fmt"

	"github.com/eliminyro/secretctl/internal/crypto"
	"github.com/eliminyro/secretctl/internal/store"
)

// Store wraps another store with transparent AES-256-GCM encryption of secret values.
type Store struct {
	inner      store.Store
	passphrase []byte
}

// New wraps inner with encryption using the given passphrase.
func New(inner store.Store, passphrase []byte) *Store {
	return &Store{inner: inner, passphrase: passphrase}
}

func (s *Store) Put(ctx context.Context, rec *store.SecretRecord, expectedVersion int) (int, error) {
	enc, err := crypto.Encrypt(rec.Value, s.passphrase)
	if err != nil {
		return 0, fmt.Errorf("encrypting value: %w", err)
	}
	clone := *rec
	clone.Value = enc
	return s.inner.Put(ctx, &clone, expectedVersion)
}

func (s *Store) Get(ctx context.Context, name string) (*store.SecretRecord, error) {
	rec, err := s.inner.Get(ctx, name)
	if err != nil {
		return nil, err
	}
	rec.Value, err = crypto.Decrypt(rec.Value, s.passphrase)
	if err != nil {
		return nil, fmt.Errorf("decrypting value: %w", err)
	}
	return rec, nil
}

func (s *Store) Delete(ctx context.Context, name string) error {
	return s.inner.Delete(ctx, name)
}

func (s *Store) List(ctx context.Context, filter store.ListFilter) ([]*store.SecretRecord, error) {
	recs, err := s.inner.List(ctx, filter)
	if err != nil {
		return nil, err
	}
	for _, rec := range recs {
		rec.Value, err = crypto.Decrypt(rec.Value, s.passphrase)
		if err != nil {
			return nil, fmt.Errorf("decrypting %s: %w", rec.Name, err)
		}
	}
	return recs, nil
}

func (s *Store) History(ctx context.Context, name string) ([]store.VersionEntry, error) {
	entries, err := s.inner.History(ctx, name)
	if err != nil {
		return nil, err
	}
	for i := range entries {
		entries[i].Value, err = crypto.Decrypt(entries[i].Value, s.passphrase)
		if err != nil {
			return nil, fmt.Errorf("decrypting version %d: %w", entries[i].Version, err)
		}
	}
	return entries, nil
}

func (s *Store) Touch(ctx context.Context, name string) error {
	return s.inner.Touch(ctx, name)
}

func (s *Store) Close() error {
	return s.inner.Close()
}
