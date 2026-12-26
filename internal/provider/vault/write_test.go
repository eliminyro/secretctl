package vault

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/eliminyro/secretctl/internal/memguard"
	"github.com/eliminyro/secretctl/internal/provider"
)

// kvFake is a stateful KV v2 server at /v1/kv/data/app that enforces cas.
type kvFake struct {
	mu        sync.Mutex
	data      map[string]any // nil = path does not exist
	version   int
	deleted   bool
	lastCAS   *int
	posts     int
	deletes   int
	dropWrite bool // accept writes but keep the old data
	conflict  bool // answer every write with a cas error that echoes the input
	postCode  int  // when set, every write answers with this status
	delCode   int  // when set, the soft-delete answers with this status
}

func (k *kvFake) handler(w http.ResponseWriter, r *http.Request) {
	k.mu.Lock()
	defer k.mu.Unlock()
	switch r.Method {
	case "GET":
		if k.data == nil || k.deleted {
			w.WriteHeader(http.StatusNotFound)
			if k.deleted {
				_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
					"data": nil, "metadata": map[string]any{"version": k.version, "deletion_time": "x"}}})
			}
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
			"data": k.data, "metadata": map[string]any{"version": k.version}}})
	case "POST":
		k.posts++
		var req struct {
			Options struct {
				CAS int `json:"cas"`
			} `json:"options"`
			Data map[string]any `json:"data"`
		}
		dec := json.NewDecoder(r.Body)
		dec.UseNumber()
		_ = dec.Decode(&req)
		if k.postCode != 0 {
			w.WriteHeader(k.postCode)
			return
		}
		cas := req.Options.CAS
		k.lastCAS = &cas
		if k.conflict || cas != k.version {
			body, _ := json.Marshal(req.Data)
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"errors": []string{"check-and-set parameter did not match the current version; got " + string(body)}})
			return
		}
		k.version++
		if !k.dropWrite {
			k.data = req.Data
			k.deleted = false
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"version": k.version}})
	case "DELETE":
		k.deletes++
		if k.delCode != 0 {
			w.WriteHeader(k.delCode)
			return
		}
		k.deleted = true
		w.WriteHeader(http.StatusNoContent)
	}
}

func newKV(t *testing.T, k *kvFake) *Provider {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/kv/data/app", k.handler)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return New(srv.URL, fixedToken("tok"))
}

func putReq(field, val string) provider.PutRequest {
	return provider.PutRequest{Path: "kv@app", Field: field, Value: memguard.NewFromString(val)}
}

func TestPutKeepsOtherFieldsAndUsesCurrentVersionAsCAS(t *testing.T) {
	k := &kvFake{data: map[string]any{"a": "1", "b": "2"}, version: 3}
	p := newKV(t, k)

	res, err := p.Put(context.Background(), putReq("c", "new-value"))
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	if *k.lastCAS != 3 {
		t.Errorf("cas = %d, want 3 (a stale cas would let a concurrent change be lost)", *k.lastCAS)
	}
	if k.data["a"] != "1" || k.data["b"] != "2" || k.data["c"] != "new-value" {
		t.Errorf("data = %v, other fields must be kept", k.data)
	}
	if res.Version != "4" || res.Action != "create" || res.Detail != "fields=3" {
		t.Errorf("result = %+v", res)
	}
}

func TestPutNewPathUsesCASZero(t *testing.T) {
	k := &kvFake{}
	p := newKV(t, k)
	if _, err := p.Put(context.Background(), putReq("f", "v")); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if *k.lastCAS != 0 {
		t.Errorf("cas = %d, want 0 for a new secret", *k.lastCAS)
	}
}

func TestPutOverSoftDeletedLatestUsesItsVersionAsCAS(t *testing.T) {
	k := &kvFake{data: map[string]any{"f": "old"}, version: 5, deleted: true}
	p := newKV(t, k)
	if _, err := p.Put(context.Background(), putReq("f", "v")); err != nil {
		t.Fatalf("Put: %v (cas 0 would be rejected by a real Vault here)", err)
	}
	if *k.lastCAS != 5 {
		t.Errorf("cas = %d, want 5", *k.lastCAS)
	}
}

func TestPutRefusesExistingFieldWithoutOverwrite(t *testing.T) {
	k := &kvFake{data: map[string]any{"f": "old"}, version: 1}
	p := newKV(t, k)
	_, err := p.Put(context.Background(), putReq("f", "new"))
	if err == nil || !strings.Contains(err.Error(), "--overwrite") {
		t.Fatalf("err = %v, want overwrite hint", err)
	}
	if k.posts != 0 {
		t.Error("a write was sent although overwrite was not allowed")
	}

	req := putReq("f", "new")
	req.Overwrite = true
	res, err := p.Put(context.Background(), req)
	if err != nil || res.Action != "overwrite" || k.data["f"] != "new" {
		t.Fatalf("overwrite: res=%+v err=%v data=%v", res, err, k.data)
	}
}

func TestPutDryRunWritesNothing(t *testing.T) {
	k := &kvFake{data: map[string]any{"a": "1"}, version: 1}
	p := newKV(t, k)
	req := putReq("b", "v")
	req.DryRun = true
	res, err := p.Put(context.Background(), req)
	if err != nil || !res.DryRun {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if k.posts != 0 {
		t.Error("dry-run sent a write")
	}
}

func TestPutConflictErrorDoesNotEchoValue(t *testing.T) {
	const secret = "s3cr3t-value-xyz"
	k := &kvFake{data: map[string]any{"a": "1"}, version: 1, conflict: true}
	p := newKV(t, k)
	_, err := p.Put(context.Background(), putReq("b", secret))
	if err == nil {
		t.Fatal("want error")
	}
	if strings.Contains(err.Error(), secret) {
		t.Errorf("error leaks the value: %v", err)
	}
	if !strings.Contains(err.Error(), "check-and-set") {
		t.Errorf("error = %v, want a check-and-set message", err)
	}
}

func TestPutFailsWhenReadBackDiffers(t *testing.T) {
	k := &kvFake{data: map[string]any{"a": "1"}, version: 1, dropWrite: true}
	p := newKV(t, k)
	_, err := p.Put(context.Background(), putReq("b", "v"))
	if err == nil || !strings.Contains(err.Error(), "version 2 was written but read-back") {
		t.Fatalf("err = %v, want a read-back failure naming the written version", err)
	}
}

func TestPutRequiresFieldAndValue(t *testing.T) {
	p := newKV(t, &kvFake{})
	if _, err := p.Put(context.Background(), putReq("", "v")); err == nil || !strings.Contains(err.Error(), "needs a field") {
		t.Errorf("put without field: err = %v", err)
	}
	if _, err := p.Put(context.Background(), putReq("f", "")); err == nil || !strings.Contains(err.Error(), "empty value") {
		t.Errorf("put of an empty value: err = %v", err)
	}
}

func TestPutAndRemoveFieldKeepLargeIntegerSiblingsExact(t *testing.T) {
	const big = json.Number("12345678901234567890")
	k := &kvFake{data: map[string]any{"big": big, "a": "1"}, version: 1}
	p := newKV(t, k)
	if _, err := p.Put(context.Background(), putReq("b", "v")); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if k.data["big"] != big {
		t.Errorf("after put big = %v, want it unchanged (float64 would round it)", k.data["big"])
	}
	if _, err := p.Delete(context.Background(), delReq("a")); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if k.data["big"] != big {
		t.Errorf("after remove-field big = %v, want it unchanged", k.data["big"])
	}
}

func TestWriteRejectsUnsafeTargets(t *testing.T) {
	k := &kvFake{data: map[string]any{"a": "1"}, version: 1}
	p := newKV(t, k)
	for _, path := range []string{"kv@a/../b", "kv@a/./b", "kv@a//b", "kv@a/", "kv@a?x=1", "kv@a#f", "kv@", "@app", "kv/../x@app"} {
		req := putReq("f", "v")
		req.Path = path
		if _, err := p.Put(context.Background(), req); err == nil || !strings.Contains(err.Error(), "vault:") {
			t.Errorf("put %q: err = %v, want a target validation error", path, err)
		}
		if _, err := p.Delete(context.Background(), provider.DeleteRequest{Path: path, Force: true}); err == nil || !strings.Contains(err.Error(), "vault:") {
			t.Errorf("delete %q: err = %v, want a target validation error", path, err)
		}
	}
	if k.posts != 0 || k.deletes != 0 {
		t.Error("an unsafe target reached the server")
	}
}

func TestWriteAuthFailureMapsToErrAuthWithoutBody(t *testing.T) {
	k := &kvFake{data: map[string]any{"a": "1"}, version: 1, postCode: http.StatusForbidden}
	p := newKV(t, k)
	_, err := p.Put(context.Background(), putReq("b", "v"))
	if !errors.Is(err, provider.ErrAuth) {
		t.Fatalf("err = %v, want ErrAuth", err)
	}
}

func delReq(field string) provider.DeleteRequest {
	return provider.DeleteRequest{Path: "kv@app", Field: field}
}

func TestDeleteFieldKeepsOthersAsNewVersion(t *testing.T) {
	k := &kvFake{data: map[string]any{"a": "1", "b": "2"}, version: 2}
	p := newKV(t, k)
	res, err := p.Delete(context.Background(), delReq("a"))
	if err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, ok := k.data["a"]; ok || k.data["b"] != "2" {
		t.Errorf("data = %v", k.data)
	}
	if *k.lastCAS != 2 || res.Version != "3" || res.Action != "remove-field" {
		t.Errorf("cas=%d res=%+v", *k.lastCAS, res)
	}
	if k.deletes != 0 {
		t.Error("removing a field must not soft-delete the secret")
	}
}

func TestDeleteMissingFieldNamesIt(t *testing.T) {
	p := newKV(t, &kvFake{data: map[string]any{"a": "1"}, version: 1})
	_, err := p.Delete(context.Background(), delReq("nope"))
	if err == nil || !strings.Contains(err.Error(), `"nope"`) {
		t.Fatalf("err = %v, want the field name", err)
	}
}

func TestDeleteLastFieldNeedsForce(t *testing.T) {
	k := &kvFake{data: map[string]any{"a": "1"}, version: 1}
	p := newKV(t, k)
	if _, err := p.Delete(context.Background(), delReq("a")); err == nil || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("err = %v, want --force hint", err)
	}
	if k.posts != 0 || k.deletes != 0 {
		t.Error("nothing may change without --force")
	}
	req := delReq("a")
	req.Force = true
	res, err := p.Delete(context.Background(), req)
	if err != nil || res.Action != "soft-delete" || k.deletes != 1 {
		t.Fatalf("res=%+v err=%v deletes=%d", res, err, k.deletes)
	}
}

func TestDeleteWholeSecretNeedsForceAndSoftDeletes(t *testing.T) {
	k := &kvFake{data: map[string]any{"a": "1", "b": "2"}, version: 1}
	p := newKV(t, k)
	if _, err := p.Delete(context.Background(), delReq("")); err == nil || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("err = %v, want --force hint", err)
	}
	if k.deletes != 0 {
		t.Fatal("deleted without --force")
	}
	req := delReq("")
	req.Force = true
	req.DryRun = true
	if res, err := p.Delete(context.Background(), req); err != nil || !res.DryRun || k.deletes != 0 {
		t.Fatalf("dry-run: res=%+v err=%v deletes=%d", res, err, k.deletes)
	}
	req.DryRun = false
	if _, err := p.Delete(context.Background(), req); err != nil || k.deletes != 1 {
		t.Fatalf("err=%v deletes=%d", err, k.deletes)
	}
}

func TestDeleteMissingSecretFails(t *testing.T) {
	p := newKV(t, &kvFake{})
	req := delReq("")
	req.Force = true
	if _, err := p.Delete(context.Background(), req); err == nil {
		t.Fatal("deleting an absent secret must fail")
	}
}

func TestDeleteFieldConflictFailsWithoutSuccess(t *testing.T) {
	k := &kvFake{data: map[string]any{"a": "1", "b": "2"}, version: 1, conflict: true}
	p := newKV(t, k)
	res, err := p.Delete(context.Background(), delReq("a"))
	if err == nil || res != nil || !strings.Contains(err.Error(), "check-and-set") {
		t.Fatalf("res=%+v err=%v, want a check-and-set failure", res, err)
	}
}

func TestDeleteFailedSoftDeleteIsAnError(t *testing.T) {
	k := &kvFake{data: map[string]any{"a": "1"}, version: 1, delCode: http.StatusInternalServerError}
	p := newKV(t, k)
	req := delReq("")
	req.Force = true
	if _, err := p.Delete(context.Background(), req); err == nil || !strings.Contains(err.Error(), "500") {
		t.Fatalf("err = %v, want the status", err)
	}
}

func TestDeleteFieldFailsWhenReadBackStillHasField(t *testing.T) {
	k := &kvFake{data: map[string]any{"a": "1", "b": "2"}, version: 4, dropWrite: true}
	p := newKV(t, k)
	_, err := p.Delete(context.Background(), delReq("a"))
	if err == nil || !strings.Contains(err.Error(), "version 5 was written") {
		t.Fatalf("err = %v, want a failure naming the written version", err)
	}
}

func TestDeleteDryRunStillRequiresForceForSoftDelete(t *testing.T) {
	k := &kvFake{data: map[string]any{"a": "1"}, version: 1}
	p := newKV(t, k)
	req := delReq("")
	req.DryRun = true
	if _, err := p.Delete(context.Background(), req); err == nil || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("err = %v, dry-run must check the same flags as the real run", err)
	}
}
