package gcp

import (
	"context"
	"strings"
	"testing"

	"cloud.google.com/go/secretmanager/apiv1/secretmanagerpb"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/eliminyro/secretctl/internal/memguard"
	"github.com/eliminyro/secretctl/internal/provider"
)

// writeMock records calls; latest is what AccessSecretVersion returns for "latest".
type writeMock struct {
	mockClient
	latestErr   error
	latestState secretmanagerpb.SecretVersion_State // zero value is STATE_UNSPECIFIED; set by newWriteMock
	calls       []string
	stored      []byte
}

func newWriteMock() *writeMock {
	m := &writeMock{}
	m.latestState = secretmanagerpb.SecretVersion_ENABLED
	m.getVersionFn = func(_ context.Context, req *secretmanagerpb.GetSecretVersionRequest) (*secretmanagerpb.SecretVersion, error) {
		m.calls = append(m.calls, "get-latest")
		if m.latestErr != nil {
			return nil, m.latestErr
		}
		return &secretmanagerpb.SecretVersion{Name: req.Name, State: m.latestState}, nil
	}
	m.accessFn = func(_ context.Context, req *secretmanagerpb.AccessSecretVersionRequest) (*secretmanagerpb.AccessSecretVersionResponse, error) {
		m.calls = append(m.calls, "readback")
		return &secretmanagerpb.AccessSecretVersionResponse{Payload: &secretmanagerpb.SecretPayload{Data: m.stored}}, nil
	}
	m.createFn = func(_ context.Context, req *secretmanagerpb.CreateSecretRequest) (*secretmanagerpb.Secret, error) {
		m.calls = append(m.calls, "create")
		if req.GetSecret().GetReplication().GetAutomatic() == nil {
			panic("create without automatic replication")
		}
		return &secretmanagerpb.Secret{}, nil
	}
	m.addVersionFn = func(_ context.Context, req *secretmanagerpb.AddSecretVersionRequest) (*secretmanagerpb.SecretVersion, error) {
		m.calls = append(m.calls, "add")
		m.stored = req.Payload.Data
		return &secretmanagerpb.SecretVersion{Name: req.Parent + "/versions/7"}, nil
	}
	return m
}

func gput(val string) provider.PutRequest {
	return provider.PutRequest{Path: "s", Project: "proj", Value: memguard.NewFromString(val)}
}

func has(calls []string, c string) bool {
	for _, x := range calls {
		if x == c {
			return true
		}
	}
	return false
}

func TestPutMissingSecretNeedsCreate(t *testing.T) {
	m := newWriteMock()
	m.latestErr = status.Error(codes.NotFound, "nf")
	p := newTestProvider(&m.mockClient)
	_, err := p.Put(context.Background(), gput("v"))
	if err == nil || !strings.Contains(err.Error(), "--create") {
		t.Fatalf("err = %v, want --create hint", err)
	}
	if has(m.calls, "create") || has(m.calls, "add") {
		t.Errorf("calls = %v, nothing may be written", m.calls)
	}
}

func TestPutCreateMakesSecretThenVersion(t *testing.T) {
	m := newWriteMock()
	m.latestErr = status.Error(codes.NotFound, "nf")
	p := newTestProvider(&m.mockClient)
	req := gput("v")
	req.Create = true
	res, err := p.Put(context.Background(), req)
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	if strings.Join(m.calls, ",") != "get-latest,create,add,readback" {
		t.Errorf("calls = %v", m.calls)
	}
	if res.Version != "7" || res.Action != "create" {
		t.Errorf("res = %+v", res)
	}
}

func TestPutCreateToleratesSecretWithoutVersions(t *testing.T) {
	m := newWriteMock()
	m.latestErr = status.Error(codes.NotFound, "nf")
	m.createFn = func(context.Context, *secretmanagerpb.CreateSecretRequest) (*secretmanagerpb.Secret, error) {
		return nil, status.Error(codes.AlreadyExists, "exists")
	}
	p := newTestProvider(&m.mockClient)
	req := gput("v")
	req.Create = true
	if _, err := p.Put(context.Background(), req); err != nil {
		t.Fatalf("an existing but empty secret must still accept a version: %v", err)
	}
}

func TestPutEnabledLatestNeedsOverwrite(t *testing.T) {
	m := newWriteMock()
	p := newTestProvider(&m.mockClient)
	if _, err := p.Put(context.Background(), gput("v")); err == nil || !strings.Contains(err.Error(), "--overwrite") {
		t.Fatalf("err = %v, want --overwrite hint", err)
	}
	if has(m.calls, "add") {
		t.Error("version added without --overwrite")
	}
	req := gput("v")
	req.Overwrite = true
	res, err := p.Put(context.Background(), req)
	if err != nil || res.Action != "add-version" {
		t.Fatalf("res=%+v err=%v", res, err)
	}
}

func TestPutOnDisabledOrDestroyedLatestAddsVersionWithoutOverwrite(t *testing.T) {
	for _, st := range []secretmanagerpb.SecretVersion_State{secretmanagerpb.SecretVersion_DISABLED, secretmanagerpb.SecretVersion_DESTROYED} {
		m := newWriteMock()
		m.latestState = st
		p := newTestProvider(&m.mockClient)
		res, err := p.Put(context.Background(), gput("v"))
		if err != nil {
			t.Fatalf("%v: %v", st, err)
		}
		if res.Action != "add-version" || !has(m.calls, "add") || has(m.calls, "create") {
			t.Errorf("%v: res=%+v calls=%v, want add-version without create", st, res, m.calls)
		}
	}
}

func TestPutPreCheckDoesNotDownloadValue(t *testing.T) {
	m := newWriteMock()
	m.latestState = secretmanagerpb.SecretVersion_DISABLED
	var accessed []string
	orig := m.accessFn
	m.accessFn = func(ctx context.Context, req *secretmanagerpb.AccessSecretVersionRequest) (*secretmanagerpb.AccessSecretVersionResponse, error) {
		accessed = append(accessed, req.Name)
		return orig(ctx, req)
	}
	p := newTestProvider(&m.mockClient)
	req := gput("v")
	req.DryRun = true
	if _, err := p.Put(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	if len(accessed) != 0 {
		t.Errorf("dry-run accessed secret payloads: %v", accessed)
	}
}

func TestPutPermissionDeniedOnCheckWritesNothing(t *testing.T) {
	m := newWriteMock()
	m.latestErr = status.Error(codes.PermissionDenied, "no")
	p := newTestProvider(&m.mockClient)
	req := gput("v")
	req.Create = true
	_, err := p.Put(context.Background(), req)
	if err == nil || !strings.Contains(err.Error(), "PermissionDenied") {
		t.Fatalf("err = %v", err)
	}
	if has(m.calls, "create") || has(m.calls, "add") {
		t.Errorf("calls = %v, nothing may be written", m.calls)
	}
}

func TestPutCreateFailureSurfacesAndSkipsAdd(t *testing.T) {
	m := newWriteMock()
	m.latestErr = status.Error(codes.NotFound, "nf")
	m.createFn = func(context.Context, *secretmanagerpb.CreateSecretRequest) (*secretmanagerpb.Secret, error) {
		return nil, status.Error(codes.PermissionDenied, "no")
	}
	p := newTestProvider(&m.mockClient)
	req := gput("v")
	req.Create = true
	_, err := p.Put(context.Background(), req)
	if err == nil || !strings.Contains(err.Error(), "PermissionDenied") || has(m.calls, "add") {
		t.Fatalf("err=%v calls=%v", err, m.calls)
	}
}

func TestPutAddFailureAfterCreateSaysSecretIsEmpty(t *testing.T) {
	m := newWriteMock()
	m.latestErr = status.Error(codes.NotFound, "nf")
	m.addVersionFn = func(context.Context, *secretmanagerpb.AddSecretVersionRequest) (*secretmanagerpb.SecretVersion, error) {
		return nil, status.Error(codes.Unavailable, "down")
	}
	p := newTestProvider(&m.mockClient)
	req := gput("v")
	req.Create = true
	_, err := p.Put(context.Background(), req)
	if err == nil || !strings.Contains(err.Error(), "created empty") || !strings.Contains(err.Error(), "--create") {
		t.Fatalf("err = %v, want the empty-secret hint", err)
	}
}

func TestPutReadBackFailureNamesWrittenVersion(t *testing.T) {
	m := newWriteMock()
	m.latestErr = status.Error(codes.NotFound, "nf")
	m.accessFn = func(context.Context, *secretmanagerpb.AccessSecretVersionRequest) (*secretmanagerpb.AccessSecretVersionResponse, error) {
		return nil, status.Error(codes.Unavailable, "down")
	}
	p := newTestProvider(&m.mockClient)
	req := gput("v")
	req.Create = true
	_, err := p.Put(context.Background(), req)
	if err == nil || !strings.Contains(err.Error(), "version 7 of s was written but read-back failed") {
		t.Fatalf("err = %v", err)
	}
}

func TestPutDryRunWritesNothing(t *testing.T) {
	m := newWriteMock()
	m.latestErr = status.Error(codes.NotFound, "nf")
	p := newTestProvider(&m.mockClient)
	req := gput("v")
	req.Create, req.DryRun = true, true
	res, err := p.Put(context.Background(), req)
	if err != nil || !res.DryRun || has(m.calls, "create") || has(m.calls, "add") {
		t.Fatalf("res=%+v err=%v calls=%v", res, err, m.calls)
	}
}

func TestPutErrorsDoNotEchoBackendMessage(t *testing.T) {
	const secret = "s3cr3t-value-xyz"
	m := newWriteMock()
	m.latestErr = status.Error(codes.NotFound, "nf")
	m.addVersionFn = func(context.Context, *secretmanagerpb.AddSecretVersionRequest) (*secretmanagerpb.SecretVersion, error) {
		return nil, status.Error(codes.InvalidArgument, "bad payload "+secret)
	}
	p := newTestProvider(&m.mockClient)
	req := gput(secret)
	req.Create = true
	_, err := p.Put(context.Background(), req)
	if err == nil || strings.Contains(err.Error(), secret) {
		t.Fatalf("err = %v, must fail without the backend message", err)
	}
	if !strings.Contains(err.Error(), "InvalidArgument") {
		t.Errorf("err = %v, want the status code", err)
	}
}

func TestPutFailsWhenReadBackDiffers(t *testing.T) {
	m := newWriteMock()
	m.latestErr = status.Error(codes.NotFound, "nf")
	orig := m.addVersionFn
	m.addVersionFn = func(ctx context.Context, req *secretmanagerpb.AddSecretVersionRequest) (*secretmanagerpb.SecretVersion, error) {
		sv, err := orig(ctx, req)
		m.stored = []byte("different")
		return sv, err
	}
	p := newTestProvider(&m.mockClient)
	req := gput("v")
	req.Create = true
	if _, err := p.Put(context.Background(), req); err == nil || !strings.Contains(err.Error(), "version 7 of s was written but read-back does not match") {
		t.Fatalf("err = %v, want read-back failure naming the version", err)
	}
}

func TestPutRejectsEmptyValueAndFields(t *testing.T) {
	p := newTestProvider(&newWriteMock().mockClient)
	if _, err := p.Put(context.Background(), gput("")); err == nil || !strings.Contains(err.Error(), "empty value") {
		t.Errorf("empty value: err = %v", err)
	}
	req := gput("v")
	req.Field = "f"
	if _, err := p.Put(context.Background(), req); err == nil || !strings.Contains(err.Error(), "does not support fields") {
		t.Errorf("field: err = %v", err)
	}
}

func TestDeleteVersionDisablesWithoutForce(t *testing.T) {
	var got string
	mc := &mockClient{disableVersionFn: func(_ context.Context, req *secretmanagerpb.DisableSecretVersionRequest) (*secretmanagerpb.SecretVersion, error) {
		got = req.Name
		return &secretmanagerpb.SecretVersion{}, nil
	}}
	p := newTestProvider(mc)
	res, err := p.Delete(context.Background(), provider.DeleteRequest{Path: "s", Project: "proj", Version: "3"})
	if err != nil || got != "projects/proj/secrets/s/versions/3" || res.Action != "disable-version" {
		t.Fatalf("res=%+v err=%v got=%q", res, err, got)
	}
}

func TestDeleteDestroyAndWholeSecretNeedForce(t *testing.T) {
	mc := &mockClient{} // unstubbed destroy/delete calls return errors, but must not be reached
	p := newTestProvider(mc)
	for _, req := range []provider.DeleteRequest{
		{Path: "s", Project: "proj", Version: "3", Destroy: true},
		{Path: "s", Project: "proj"},
	} {
		_, err := p.Delete(context.Background(), req)
		if err == nil || !strings.Contains(err.Error(), "--force") {
			t.Errorf("req %+v: err = %v, want --force hint", req, err)
		}
	}

	var destroyed, deleted bool
	mc.destroyVersionFn = func(context.Context, *secretmanagerpb.DestroySecretVersionRequest) (*secretmanagerpb.SecretVersion, error) {
		destroyed = true
		return &secretmanagerpb.SecretVersion{}, nil
	}
	mc.deleteFn = func(context.Context, *secretmanagerpb.DeleteSecretRequest) error { deleted = true; return nil }
	if _, err := p.Delete(context.Background(), provider.DeleteRequest{Path: "s", Project: "proj", Version: "3", Destroy: true, Force: true}); err != nil || !destroyed {
		t.Errorf("destroy: err=%v destroyed=%v", err, destroyed)
	}
	if _, err := p.Delete(context.Background(), provider.DeleteRequest{Path: "s", Project: "proj", Force: true}); err != nil || !deleted {
		t.Errorf("delete: err=%v deleted=%v", err, deleted)
	}
}

func TestDeleteRejectsNonNumericVersionAndDryRunChangesNothing(t *testing.T) {
	p := newTestProvider(&mockClient{})
	if _, err := p.Delete(context.Background(), provider.DeleteRequest{Path: "s", Project: "proj", Version: "latest"}); err == nil || !strings.Contains(err.Error(), "must be a number") {
		t.Errorf("version alias: err = %v", err)
	}
}

func TestDeleteDryRunChecksExistenceAndFlags(t *testing.T) {
	var deleted bool
	mc := &mockClient{
		getSecretFn: func(_ context.Context, req *secretmanagerpb.GetSecretRequest) (*secretmanagerpb.Secret, error) {
			if strings.HasSuffix(req.Name, "/missing") {
				return nil, status.Error(codes.NotFound, "nf")
			}
			return &secretmanagerpb.Secret{}, nil
		},
		getVersionFn: func(_ context.Context, req *secretmanagerpb.GetSecretVersionRequest) (*secretmanagerpb.SecretVersion, error) {
			if strings.HasSuffix(req.Name, "/versions/9") {
				return nil, status.Error(codes.NotFound, "nf")
			}
			return &secretmanagerpb.SecretVersion{}, nil
		},
		deleteFn: func(context.Context, *secretmanagerpb.DeleteSecretRequest) error { deleted = true; return nil },
	}
	p := newTestProvider(mc)
	ctx := context.Background()

	if res, err := p.Delete(ctx, provider.DeleteRequest{Path: "s", Project: "proj", Force: true, DryRun: true}); err != nil || !res.DryRun {
		t.Fatalf("existing secret: res=%+v err=%v", res, err)
	}
	if _, err := p.Delete(ctx, provider.DeleteRequest{Path: "missing", Project: "proj", Force: true, DryRun: true}); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Errorf("missing secret: err = %v", err)
	}
	if _, err := p.Delete(ctx, provider.DeleteRequest{Path: "s", Project: "proj", Version: "9", DryRun: true}); err == nil || !strings.Contains(err.Error(), "version 9 not found") {
		t.Errorf("missing version: err = %v", err)
	}
	if _, err := p.Delete(ctx, provider.DeleteRequest{Path: "s", Project: "proj", DryRun: true}); err == nil || !strings.Contains(err.Error(), "--force") {
		t.Errorf("dry-run without force: err = %v", err)
	}
	if deleted {
		t.Error("dry-run deleted the secret")
	}
}
