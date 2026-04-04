// Package storetest provides a shared contract test suite that any store.Store
// implementation must pass. Call RunContractTests from your implementation's
// test file with a factory function that creates a fresh store for each test.
package storetest

import (
	"context"
	"testing"
	"time"

	"github.com/eliminyro/secretctl/internal/store"
)

// Factory creates a fresh, empty store for a single test. The returned cleanup
// function is called after the test completes.
type Factory func(t *testing.T) (store.Store, func())

// RunContractTests runs the full contract suite against a store implementation.
func RunContractTests(t *testing.T, factory Factory) {
	t.Helper()

	t.Run("PutAndGet", func(t *testing.T) { testPutAndGet(t, factory) })
	t.Run("PutNewReturnsVersion1", func(t *testing.T) { testPutNewReturnsVersion1(t, factory) })
	t.Run("PutUpdateIncrementsVersion", func(t *testing.T) { testPutUpdateIncrementsVersion(t, factory) })
	t.Run("PutOptimisticLocking", func(t *testing.T) { testPutOptimisticLocking(t, factory) })
	t.Run("PutOptimisticLockZeroBypass", func(t *testing.T) { testPutOptimisticLockZeroBypass(t, factory) })
	t.Run("GetNotFound", func(t *testing.T) { testGetNotFound(t, factory) })
	t.Run("DeleteExisting", func(t *testing.T) { testDeleteExisting(t, factory) })
	t.Run("DeleteNotFound", func(t *testing.T) { testDeleteNotFound(t, factory) })
	t.Run("DeleteThenGet", func(t *testing.T) { testDeleteThenGet(t, factory) })
	t.Run("ListAll", func(t *testing.T) { testListAll(t, factory) })
	t.Run("ListByProvider", func(t *testing.T) { testListByProvider(t, factory) })
	t.Run("ListByPrefix", func(t *testing.T) { testListByPrefix(t, factory) })
	t.Run("ListPagination", func(t *testing.T) { testListPagination(t, factory) })
	t.Run("ListExpiredFilter", func(t *testing.T) { testListExpiredFilter(t, factory) })
	t.Run("ListEmpty", func(t *testing.T) { testListEmpty(t, factory) })
	t.Run("History", func(t *testing.T) { testHistory(t, factory) })
	t.Run("HistoryNotFound", func(t *testing.T) { testHistoryNotFound(t, factory) })
	t.Run("HistoryOrderNewestFirst", func(t *testing.T) { testHistoryOrderNewestFirst(t, factory) })
	t.Run("Touch", func(t *testing.T) { testTouch(t, factory) })
	t.Run("TouchNotFound", func(t *testing.T) { testTouchNotFound(t, factory) })
	t.Run("TouchIncrementsVersion", func(t *testing.T) { testTouchIncrementsVersion(t, factory) })
	t.Run("Metadata", func(t *testing.T) { testMetadata(t, factory) })
	t.Run("MetadataUpdate", func(t *testing.T) { testMetadataUpdate(t, factory) })
	t.Run("EmptyName", func(t *testing.T) { testEmptyName(t, factory) })
	t.Run("LargeValue", func(t *testing.T) { testLargeValue(t, factory) })
	t.Run("SpecialCharsInName", func(t *testing.T) { testSpecialCharsInName(t, factory) })
	t.Run("TimestampsSet", func(t *testing.T) { testTimestampsSet(t, factory) })
	t.Run("UpdatedAtChanges", func(t *testing.T) { testUpdatedAtChanges(t, factory) })
	t.Run("ExpiresAt", func(t *testing.T) { testExpiresAt(t, factory) })
	t.Run("CancelledContext", func(t *testing.T) { testCancelledContext(t, factory) })
}

func makeRec(name, provider, path string, value []byte) *store.SecretRecord {
	return &store.SecretRecord{
		Name:     name,
		Provider: provider,
		Path:     path,
		Value:    value,
	}
}

func mustPut(t *testing.T, s store.Store, rec *store.SecretRecord, expectedVersion int) int {
	t.Helper()
	v, err := s.Put(context.Background(), rec, expectedVersion)
	if err != nil {
		t.Fatalf("Put(%q): %v", rec.Name, err)
	}
	return v
}

// --- Basic CRUD ---

func testPutAndGet(t *testing.T, factory Factory) {
	s, cleanup := factory(t)
	defer cleanup()

	rec := makeRec("db/password", "vault", "ansible@common:db_password", []byte("encrypted-value"))
	rec.Meta = map[string]string{"env": "prod"}

	mustPut(t, s, rec, 0)

	got, err := s.Get(context.Background(), "db/password")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}

	if got.Name != "db/password" {
		t.Errorf("name: expected db/password, got %s", got.Name)
	}
	if got.Provider != "vault" {
		t.Errorf("provider: expected vault, got %s", got.Provider)
	}
	if got.Path != "ansible@common:db_password" {
		t.Errorf("path: expected ansible@common:db_password, got %s", got.Path)
	}
	if string(got.Value) != "encrypted-value" {
		t.Errorf("value: expected encrypted-value, got %s", got.Value)
	}
	if got.Version != 1 {
		t.Errorf("version: expected 1, got %d", got.Version)
	}
	if got.Meta["env"] != "prod" {
		t.Errorf("meta: expected env=prod, got %v", got.Meta)
	}
}

func testPutNewReturnsVersion1(t *testing.T, factory Factory) {
	s, cleanup := factory(t)
	defer cleanup()

	v := mustPut(t, s, makeRec("new-secret", "vault", "p", []byte("v")), 0)
	if v != 1 {
		t.Errorf("expected version 1, got %d", v)
	}
}

func testPutUpdateIncrementsVersion(t *testing.T, factory Factory) {
	s, cleanup := factory(t)
	defer cleanup()

	rec := makeRec("counter", "vault", "p", []byte("v1"))
	v1 := mustPut(t, s, rec, 0)

	rec.Value = []byte("v2")
	v2, err := s.Put(context.Background(), rec, v1)
	if err != nil {
		t.Fatalf("Put v2: %v", err)
	}
	if v2 != 2 {
		t.Errorf("expected version 2, got %d", v2)
	}

	rec.Value = []byte("v3")
	v3, err := s.Put(context.Background(), rec, v2)
	if err != nil {
		t.Fatalf("Put v3: %v", err)
	}
	if v3 != 3 {
		t.Errorf("expected version 3, got %d", v3)
	}
}

func testPutOptimisticLocking(t *testing.T, factory Factory) {
	s, cleanup := factory(t)
	defer cleanup()

	rec := makeRec("locked", "vault", "p", []byte("v1"))
	mustPut(t, s, rec, 0)

	rec.Value = []byte("v2")
	_, err := s.Put(context.Background(), rec, 99) // wrong version
	if err == nil {
		t.Fatal("expected ErrConflict")
	}
	if err != store.ErrConflict {
		t.Errorf("expected ErrConflict, got %v", err)
	}
}

func testPutOptimisticLockZeroBypass(t *testing.T, factory Factory) {
	s, cleanup := factory(t)
	defer cleanup()

	rec := makeRec("bypassed", "vault", "p", []byte("v1"))
	mustPut(t, s, rec, 0)

	// expectedVersion=0 means "don't check, just upsert"
	rec.Value = []byte("v2")
	v, err := s.Put(context.Background(), rec, 0)
	if err != nil {
		t.Fatalf("Put with 0 expected: %v", err)
	}
	if v != 2 {
		t.Errorf("expected version 2, got %d", v)
	}
}

// --- Get ---

func testGetNotFound(t *testing.T, factory Factory) {
	s, cleanup := factory(t)
	defer cleanup()

	_, err := s.Get(context.Background(), "nonexistent")
	if err == nil {
		t.Fatal("expected ErrNotFound")
	}
	if err != store.ErrNotFound {
		t.Errorf("expected ErrNotFound, got %v", err)
	}
}

// --- Delete ---

func testDeleteExisting(t *testing.T, factory Factory) {
	s, cleanup := factory(t)
	defer cleanup()

	mustPut(t, s, makeRec("doomed", "vault", "p", []byte("v")), 0)

	if err := s.Delete(context.Background(), "doomed"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
}

func testDeleteNotFound(t *testing.T, factory Factory) {
	s, cleanup := factory(t)
	defer cleanup()

	err := s.Delete(context.Background(), "ghost")
	if err == nil {
		t.Fatal("expected ErrNotFound")
	}
	if err != store.ErrNotFound {
		t.Errorf("expected ErrNotFound, got %v", err)
	}
}

func testDeleteThenGet(t *testing.T, factory Factory) {
	s, cleanup := factory(t)
	defer cleanup()

	mustPut(t, s, makeRec("temp", "vault", "p", []byte("v")), 0)
	_ = s.Delete(context.Background(), "temp")

	_, err := s.Get(context.Background(), "temp")
	if err != store.ErrNotFound {
		t.Errorf("expected ErrNotFound after delete, got %v", err)
	}
}

// --- List ---

func testListAll(t *testing.T, factory Factory) {
	s, cleanup := factory(t)
	defer cleanup()

	mustPut(t, s, makeRec("a", "vault", "p", []byte("v")), 0)
	mustPut(t, s, makeRec("b", "gcp", "p", []byte("v")), 0)
	mustPut(t, s, makeRec("c", "vault", "p", []byte("v")), 0)

	recs, err := s.List(context.Background(), store.ListFilter{})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(recs) != 3 {
		t.Errorf("expected 3, got %d", len(recs))
	}
}

func testListByProvider(t *testing.T, factory Factory) {
	s, cleanup := factory(t)
	defer cleanup()

	mustPut(t, s, makeRec("v1", "vault", "p", []byte("v")), 0)
	mustPut(t, s, makeRec("g1", "gcp", "p", []byte("v")), 0)
	mustPut(t, s, makeRec("v2", "vault", "p", []byte("v")), 0)

	recs, err := s.List(context.Background(), store.ListFilter{Provider: "vault"})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(recs) != 2 {
		t.Errorf("expected 2 vault secrets, got %d", len(recs))
	}
	for _, r := range recs {
		if r.Provider != "vault" {
			t.Errorf("expected provider=vault, got %s", r.Provider)
		}
	}
}

func testListByPrefix(t *testing.T, factory Factory) {
	s, cleanup := factory(t)
	defer cleanup()

	mustPut(t, s, makeRec("prod/db", "vault", "p", []byte("v")), 0)
	mustPut(t, s, makeRec("prod/api", "vault", "p", []byte("v")), 0)
	mustPut(t, s, makeRec("staging/db", "vault", "p", []byte("v")), 0)

	recs, err := s.List(context.Background(), store.ListFilter{Prefix: "prod/"})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(recs) != 2 {
		t.Errorf("expected 2 with prod/ prefix, got %d", len(recs))
	}
}

func testListPagination(t *testing.T, factory Factory) {
	s, cleanup := factory(t)
	defer cleanup()

	for i := 0; i < 5; i++ {
		mustPut(t, s, makeRec("item-"+string(rune('a'+i)), "vault", "p", []byte("v")), 0)
	}

	// Page 1
	page1, err := s.List(context.Background(), store.ListFilter{Limit: 2, Offset: 0})
	if err != nil {
		t.Fatalf("List page1: %v", err)
	}
	if len(page1) != 2 {
		t.Errorf("page1: expected 2, got %d", len(page1))
	}

	// Page 2
	page2, err := s.List(context.Background(), store.ListFilter{Limit: 2, Offset: 2})
	if err != nil {
		t.Fatalf("List page2: %v", err)
	}
	if len(page2) != 2 {
		t.Errorf("page2: expected 2, got %d", len(page2))
	}

	// Page 3 (partial)
	page3, err := s.List(context.Background(), store.ListFilter{Limit: 2, Offset: 4})
	if err != nil {
		t.Fatalf("List page3: %v", err)
	}
	if len(page3) != 1 {
		t.Errorf("page3: expected 1, got %d", len(page3))
	}

	// No overlap between pages
	if len(page1) > 0 && len(page2) > 0 && page1[0].Name == page2[0].Name {
		t.Error("page1 and page2 should not overlap")
	}
}

func testListExpiredFilter(t *testing.T, factory Factory) {
	s, cleanup := factory(t)
	defer cleanup()

	past := time.Now().Add(-1 * time.Hour)
	future := time.Now().Add(24 * time.Hour)

	expired := makeRec("expired", "vault", "p", []byte("v"))
	expired.ExpiresAt = &past
	mustPut(t, s, expired, 0)

	valid := makeRec("valid", "vault", "p", []byte("v"))
	valid.ExpiresAt = &future
	mustPut(t, s, valid, 0)

	noExpiry := makeRec("eternal", "vault", "p", []byte("v"))
	mustPut(t, s, noExpiry, 0)

	// Only expired
	tr := true
	recs, err := s.List(context.Background(), store.ListFilter{Expired: &tr})
	if err != nil {
		t.Fatalf("List expired: %v", err)
	}
	if len(recs) != 1 || recs[0].Name != "expired" {
		t.Errorf("expected only 'expired', got %v", names(recs))
	}

	// Only non-expired (includes no-expiry)
	fa := false
	recs, err = s.List(context.Background(), store.ListFilter{Expired: &fa})
	if err != nil {
		t.Fatalf("List non-expired: %v", err)
	}
	if len(recs) != 2 {
		t.Errorf("expected 2 non-expired, got %d: %v", len(recs), names(recs))
	}
}

func testListEmpty(t *testing.T, factory Factory) {
	s, cleanup := factory(t)
	defer cleanup()

	recs, err := s.List(context.Background(), store.ListFilter{})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(recs) != 0 {
		t.Errorf("expected 0, got %d", len(recs))
	}
}

// --- History ---

func testHistory(t *testing.T, factory Factory) {
	s, cleanup := factory(t)
	defer cleanup()

	rec := makeRec("versioned", "vault", "p", []byte("v1"))
	v1 := mustPut(t, s, rec, 0)

	rec.Value = []byte("v2")
	mustPut(t, s, rec, v1)

	rec.Value = []byte("v3")
	mustPut(t, s, rec, 2)

	entries, err := s.History(context.Background(), "versioned")
	if err != nil {
		t.Fatalf("History: %v", err)
	}
	if len(entries) != 3 {
		t.Fatalf("expected 3 versions, got %d", len(entries))
	}

	// Verify values match versions
	for _, e := range entries {
		expected := "v" + string(rune('0'+e.Version))
		if string(e.Value) != expected {
			t.Errorf("version %d: expected %q, got %q", e.Version, expected, e.Value)
		}
	}
}

func testHistoryNotFound(t *testing.T, factory Factory) {
	s, cleanup := factory(t)
	defer cleanup()

	entries, err := s.History(context.Background(), "ghost")
	if err != nil {
		t.Fatalf("History: %v", err)
	}
	if len(entries) != 0 {
		t.Errorf("expected 0 entries for nonexistent, got %d", len(entries))
	}
}

func testHistoryOrderNewestFirst(t *testing.T, factory Factory) {
	s, cleanup := factory(t)
	defer cleanup()

	rec := makeRec("ordered", "vault", "p", []byte("v1"))
	v := mustPut(t, s, rec, 0)

	rec.Value = []byte("v2")
	v, _ = s.Put(context.Background(), rec, v)

	rec.Value = []byte("v3")
	_, _ = s.Put(context.Background(), rec, v)

	entries, err := s.History(context.Background(), "ordered")
	if err != nil {
		t.Fatalf("History: %v", err)
	}

	for i := 1; i < len(entries); i++ {
		if entries[i].Version >= entries[i-1].Version {
			t.Errorf("history not ordered newest-first: version %d before %d",
				entries[i-1].Version, entries[i].Version)
		}
	}
}

// --- Touch ---

func testTouch(t *testing.T, factory Factory) {
	s, cleanup := factory(t)
	defer cleanup()

	mustPut(t, s, makeRec("touchable", "vault", "p", []byte("v")), 0)

	before, _ := s.Get(context.Background(), "touchable")
	if before.RotatedAt != nil {
		t.Error("RotatedAt should be nil before touch")
	}

	time.Sleep(10 * time.Millisecond) // ensure timestamp differs

	if err := s.Touch(context.Background(), "touchable"); err != nil {
		t.Fatalf("Touch: %v", err)
	}

	after, _ := s.Get(context.Background(), "touchable")
	if after.RotatedAt == nil {
		t.Fatal("RotatedAt should be set after touch")
	}
	if !after.RotatedAt.After(before.CreatedAt) {
		t.Error("RotatedAt should be after CreatedAt")
	}
}

func testTouchNotFound(t *testing.T, factory Factory) {
	s, cleanup := factory(t)
	defer cleanup()

	err := s.Touch(context.Background(), "ghost")
	if err == nil {
		t.Fatal("expected ErrNotFound")
	}
	if err != store.ErrNotFound {
		t.Errorf("expected ErrNotFound, got %v", err)
	}
}

func testTouchIncrementsVersion(t *testing.T, factory Factory) {
	s, cleanup := factory(t)
	defer cleanup()

	mustPut(t, s, makeRec("touch-ver", "vault", "p", []byte("v")), 0)

	before, _ := s.Get(context.Background(), "touch-ver")
	_ = s.Touch(context.Background(), "touch-ver")
	after, _ := s.Get(context.Background(), "touch-ver")

	if after.Version != before.Version+1 {
		t.Errorf("expected version %d, got %d", before.Version+1, after.Version)
	}
}

// --- Metadata ---

func testMetadata(t *testing.T, factory Factory) {
	s, cleanup := factory(t)
	defer cleanup()

	rec := makeRec("with-meta", "vault", "p", []byte("v"))
	rec.Meta = map[string]string{
		"env":      "production",
		"team":     "platform",
		"rotation": "30d",
	}
	mustPut(t, s, rec, 0)

	got, _ := s.Get(context.Background(), "with-meta")
	if len(got.Meta) != 3 {
		t.Errorf("expected 3 meta keys, got %d: %v", len(got.Meta), got.Meta)
	}
	if got.Meta["env"] != "production" {
		t.Errorf("meta env: expected production, got %s", got.Meta["env"])
	}
	if got.Meta["team"] != "platform" {
		t.Errorf("meta team: expected platform, got %s", got.Meta["team"])
	}
}

func testMetadataUpdate(t *testing.T, factory Factory) {
	s, cleanup := factory(t)
	defer cleanup()

	rec := makeRec("meta-update", "vault", "p", []byte("v"))
	rec.Meta = map[string]string{"key": "old"}
	v := mustPut(t, s, rec, 0)

	rec.Meta = map[string]string{"key": "new", "extra": "added"}
	mustPut(t, s, rec, v)

	got, _ := s.Get(context.Background(), "meta-update")
	if got.Meta["key"] != "new" {
		t.Errorf("expected key=new, got %s", got.Meta["key"])
	}
	if got.Meta["extra"] != "added" {
		t.Errorf("expected extra=added, got %s", got.Meta["extra"])
	}
}

// --- Edge cases ---

func testEmptyName(t *testing.T, factory Factory) {
	s, cleanup := factory(t)
	defer cleanup()

	// Implementations should handle empty name gracefully — either store it
	// or return an error. We just check it doesn't panic.
	rec := makeRec("", "vault", "p", []byte("v"))
	_, err := s.Put(context.Background(), rec, 0)
	// Either success or a reasonable error is fine
	_ = err
}

func testLargeValue(t *testing.T, factory Factory) {
	s, cleanup := factory(t)
	defer cleanup()

	// 1MB encrypted value — realistic for certificates or large configs
	large := make([]byte, 1<<20)
	for i := range large {
		large[i] = byte(i % 256)
	}

	mustPut(t, s, makeRec("large", "vault", "p", large), 0)

	got, err := s.Get(context.Background(), "large")
	if err != nil {
		t.Fatalf("Get large: %v", err)
	}
	if len(got.Value) != len(large) {
		t.Errorf("expected %d bytes, got %d", len(large), len(got.Value))
	}
}

func testSpecialCharsInName(t *testing.T, factory Factory) {
	s, cleanup := factory(t)
	defer cleanup()

	names := []string{
		"prod/db/password",
		"secret-with-dashes",
		"secret.with.dots",
		"secret_with_underscores",
		"CamelCaseName",
		"secret with spaces",
	}

	for _, name := range names {
		mustPut(t, s, makeRec(name, "vault", "p", []byte("v")), 0)
		got, err := s.Get(context.Background(), name)
		if err != nil {
			t.Errorf("Get(%q): %v", name, err)
			continue
		}
		if got.Name != name {
			t.Errorf("expected name %q, got %q", name, got.Name)
		}
	}
}

// --- Timestamps ---

func testTimestampsSet(t *testing.T, factory Factory) {
	s, cleanup := factory(t)
	defer cleanup()

	before := time.Now().Add(-1 * time.Second)
	mustPut(t, s, makeRec("timestamped", "vault", "p", []byte("v")), 0)
	after := time.Now().Add(1 * time.Second)

	got, _ := s.Get(context.Background(), "timestamped")
	if got.CreatedAt.Before(before) || got.CreatedAt.After(after) {
		t.Errorf("CreatedAt %v not in expected range [%v, %v]", got.CreatedAt, before, after)
	}
	if got.UpdatedAt.Before(before) || got.UpdatedAt.After(after) {
		t.Errorf("UpdatedAt %v not in expected range [%v, %v]", got.UpdatedAt, before, after)
	}
}

func testUpdatedAtChanges(t *testing.T, factory Factory) {
	s, cleanup := factory(t)
	defer cleanup()

	rec := makeRec("updated", "vault", "p", []byte("v1"))
	v := mustPut(t, s, rec, 0)

	first, _ := s.Get(context.Background(), "updated")

	time.Sleep(10 * time.Millisecond)

	rec.Value = []byte("v2")
	mustPut(t, s, rec, v)

	second, _ := s.Get(context.Background(), "updated")

	if !second.UpdatedAt.After(first.UpdatedAt) {
		t.Errorf("UpdatedAt should increase: first=%v second=%v", first.UpdatedAt, second.UpdatedAt)
	}
	// CreatedAt should not change
	if !second.CreatedAt.Equal(first.CreatedAt) {
		t.Errorf("CreatedAt should be stable: first=%v second=%v", first.CreatedAt, second.CreatedAt)
	}
}

func testExpiresAt(t *testing.T, factory Factory) {
	s, cleanup := factory(t)
	defer cleanup()

	exp := time.Now().Add(24 * time.Hour).Truncate(time.Millisecond)
	rec := makeRec("expiring", "vault", "p", []byte("v"))
	rec.ExpiresAt = &exp
	mustPut(t, s, rec, 0)

	got, _ := s.Get(context.Background(), "expiring")
	if got.ExpiresAt == nil {
		t.Fatal("ExpiresAt should be set")
	}
	// Allow 1 second tolerance for DB timestamp precision
	diff := got.ExpiresAt.Sub(exp)
	if diff < -time.Second || diff > time.Second {
		t.Errorf("ExpiresAt: expected ~%v, got %v (diff %v)", exp, *got.ExpiresAt, diff)
	}
}

// --- Context cancellation ---

func testCancelledContext(t *testing.T, factory Factory) {
	s, cleanup := factory(t)
	defer cleanup()

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // already cancelled

	// Should return an error, not panic
	_, err := s.Get(ctx, "anything")
	if err == nil {
		// Some in-memory stores might not check context — that's acceptable
		t.Log("store did not return error for cancelled context (acceptable for in-memory)")
	}
}

// helpers

func names(recs []*store.SecretRecord) []string {
	out := make([]string, len(recs))
	for i, r := range recs {
		out[i] = r.Name
	}
	return out
}
