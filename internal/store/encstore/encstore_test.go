package encstore

import (
	"context"
	"testing"

	"github.com/eliminyro/secretctl/internal/store"
	"github.com/eliminyro/secretctl/internal/store/sqlitestore"
)

func newTestStore(t *testing.T) store.Store {
	t.Helper()
	inner, err := sqlitestore.New(":memory:", "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = inner.Close() })
	return New(inner, []byte("test-passphrase"))
}

func TestPutGet_RoundTrip(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	secret := []byte("super-secret-value")
	rec := &store.SecretRecord{
		Name:     "test/key",
		Provider: "generic",
		Value:    secret,
	}

	ver, err := st.Put(ctx, rec, 0)
	if err != nil {
		t.Fatalf("put: %v", err)
	}
	if ver != 1 {
		t.Fatalf("expected version 1, got %d", ver)
	}

	got, err := st.Get(ctx, "test/key")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if string(got.Value) != string(secret) {
		t.Errorf("expected %q, got %q", secret, got.Value)
	}
}

func TestStoredValueIsEncrypted(t *testing.T) {
	ctx := context.Background()
	inner, err := sqlitestore.New(":memory:", "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = inner.Close() }()

	enc := New(inner, []byte("test-passphrase"))

	secret := []byte("plaintext-secret")
	rec := &store.SecretRecord{
		Name:     "test/key",
		Provider: "generic",
		Value:    secret,
	}
	if _, err := enc.Put(ctx, rec, 0); err != nil {
		t.Fatal(err)
	}

	// Read directly from inner store — value should NOT be plaintext
	raw, err := inner.Get(ctx, "test/key")
	if err != nil {
		t.Fatal(err)
	}
	if string(raw.Value) == string(secret) {
		t.Error("value stored in inner store should be encrypted, not plaintext")
	}
}

func TestList_DecryptsAll(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	for _, name := range []string{"a", "b", "c"} {
		if _, err := st.Put(ctx, &store.SecretRecord{
			Name:     name,
			Provider: "generic",
			Value:    []byte("value-" + name),
		}, 0); err != nil {
			t.Fatal(err)
		}
	}

	recs, err := st.List(ctx, store.ListFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 3 {
		t.Fatalf("expected 3 records, got %d", len(recs))
	}
	for _, rec := range recs {
		if string(rec.Value) != "value-"+rec.Name {
			t.Errorf("%s: expected %q, got %q", rec.Name, "value-"+rec.Name, rec.Value)
		}
	}
}

func TestHistory_DecryptsAll(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	rec := &store.SecretRecord{Name: "versioned", Provider: "generic", Value: []byte("v1")}
	if _, err := st.Put(ctx, rec, 0); err != nil {
		t.Fatal(err)
	}
	rec.Value = []byte("v2")
	if _, err := st.Put(ctx, rec, 1); err != nil {
		t.Fatal(err)
	}

	entries, err := st.History(ctx, "versioned")
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("expected 2 entries, got %d", len(entries))
	}
	if string(entries[0].Value) != "v2" {
		t.Errorf("latest: expected %q, got %q", "v2", entries[0].Value)
	}
	if string(entries[1].Value) != "v1" {
		t.Errorf("oldest: expected %q, got %q", "v1", entries[1].Value)
	}
}
