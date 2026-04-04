// Package sync provides a client that synchronises a local SQLite cache with
// a remote store, using last-write-wins (by UpdatedAt) conflict resolution.
package sync

import (
	"context"
	"fmt"
	"time"

	"github.com/eliminyro/secretctl/internal/store"
	"github.com/eliminyro/secretctl/internal/store/sqlitestore"
)

// Client synchronises secrets between a local cache and a remote store.
type Client struct {
	local  *sqlitestore.Store
	remote store.Store
}

// NewClient creates a new sync client.
func NewClient(local *sqlitestore.Store, remote store.Store) *Client {
	return &Client{local: local, remote: remote}
}

// Sync fetches all secrets from the remote store, upserts into the local
// cache (remote wins when UpdatedAt is newer), and marks local-only secrets
// as stale.
func (c *Client) Sync(ctx context.Context) error {
	// Fetch all remote secrets.
	remoteRecs, err := c.remote.List(ctx, store.ListFilter{})
	if err != nil {
		return fmt.Errorf("listing remote secrets: %w", err)
	}

	remoteNames := make(map[string]struct{}, len(remoteRecs))

	for _, rr := range remoteRecs {
		remoteNames[rr.Name] = struct{}{}

		localRec, err := c.local.Get(ctx, rr.Name)
		if err == store.ErrNotFound {
			// New secret — insert.
			if _, err := c.local.Put(ctx, rr, 0); err != nil {
				return fmt.Errorf("inserting %q: %w", rr.Name, err)
			}
			continue
		}
		if err != nil {
			return fmt.Errorf("getting local %q: %w", rr.Name, err)
		}

		// Conflict resolution: remote wins if its UpdatedAt >= local.
		if !rr.UpdatedAt.Before(localRec.UpdatedAt) {
			if _, err := c.local.Put(ctx, rr, 0); err != nil {
				return fmt.Errorf("updating %q: %w", rr.Name, err)
			}
		}
	}

	// Mark local-only secrets as stale.
	localRecs, err := c.local.List(ctx, store.ListFilter{})
	if err != nil {
		return fmt.Errorf("listing local secrets: %w", err)
	}

	var staleNames []string
	for _, lr := range localRecs {
		if _, ok := remoteNames[lr.Name]; !ok {
			staleNames = append(staleNames, lr.Name)
		}
	}

	if err := c.local.MarkStale(ctx, staleNames); err != nil {
		return fmt.Errorf("marking stale: %w", err)
	}

	// Record sync timestamp.
	if err := c.local.SetLastSyncTime(ctx, time.Now().UTC()); err != nil {
		return fmt.Errorf("setting last sync time: %w", err)
	}

	return nil
}
