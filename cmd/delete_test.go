package cmd

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
)

func runDeleteCmd(t *testing.T, force, destroy, dry bool, args ...string) (string, error) {
	t.Helper()
	old := deleteOpts
	t.Cleanup(func() { deleteOpts = old })
	deleteOpts.force, deleteOpts.destroy, deleteOpts.dryRun = force, destroy, dry

	var out bytes.Buffer
	deleteCmd.SetOut(&out)
	deleteCmd.SetErr(&out)
	deleteCmd.SetContext(context.Background())
	t.Cleanup(func() { deleteCmd.SetOut(nil); deleteCmd.SetErr(nil) })
	err := runDelete(deleteCmd, args)
	return out.String(), err
}

func TestDelete_MapsRefsAndFlagsToRequest(t *testing.T) {
	v := newWriterStub(t, "vault")
	out, err := runDeleteCmd(t, true, false, false, "vault:m@p:f")
	if err != nil {
		t.Fatalf("delete: %v", err)
	}
	r := v.deletes[0]
	if r.Path != "m@p" || r.Field != "f" || !r.Force {
		t.Errorf("request = %+v", r)
	}
	if !strings.Contains(out, "vault:m@p:f") || !strings.Contains(out, "version=4") {
		t.Errorf("out = %q", out)
	}

	g := newWriterStub(t, "gcp")
	if _, err := runDeleteCmd(t, true, true, true, "gcp:proj/s:3"); err != nil {
		t.Fatalf("delete gcp: %v", err)
	}
	r = g.deletes[0]
	if r.Project != "proj" || r.Path != "s" || r.Version != "3" || !r.Destroy || !r.DryRun {
		t.Errorf("request = %+v", r)
	}
}

func TestDelete_UnsupportedProviderAndError(t *testing.T) {
	if _, err := runDeleteCmd(t, false, false, false, "secret:x"); err == nil || !strings.Contains(err.Error(), "does not support writes") {
		t.Fatalf("err = %v", err)
	}
	w := newWriterStub(t, "vault")
	w.err = errors.New("denied")
	out, err := runDeleteCmd(t, true, false, false, "vault:m@p")
	if err == nil || out != "" {
		t.Fatalf("err=%v out=%q, a failure must exit non-zero with no success line", err, out)
	}
}

func TestDelete_DryRunLineAndVaultDestroyRejected(t *testing.T) {
	w := newWriterStub(t, "vault")
	out, err := runDeleteCmd(t, true, false, true, "vault:m@p:f")
	if err != nil || !strings.HasPrefix(out, "dry-run: would delete vault:m@p:f: soft-delete") {
		t.Fatalf("out=%q err=%v", out, err)
	}
	n := len(w.deletes)
	if _, err := runDeleteCmd(t, true, true, false, "vault:m@p:f"); err == nil || !strings.Contains(err.Error(), "--destroy applies to gcp") {
		t.Errorf("--destroy on vault: err = %v", err)
	}
	if len(w.deletes) != n {
		t.Error("a rejected delete reached the provider")
	}
}
