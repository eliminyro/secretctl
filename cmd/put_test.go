package cmd

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/eliminyro/secretctl/internal/provider"
)

// writerStub records writes. It also serves Fetch for --from.
type writerStub struct {
	stubReader
	fetchValue string
	puts       []provider.PutRequest
	putValues  []string
	deletes    []provider.DeleteRequest
	err        error
}

func (w *writerStub) Fetch(context.Context, provider.FetchRequest) (*provider.Secret, error) {
	return &provider.Secret{Value: w.fetchValue}, nil
}

func (w *writerStub) Put(_ context.Context, req provider.PutRequest) (*provider.WriteResult, error) {
	w.puts = append(w.puts, req)
	w.putValues = append(w.putValues, string(req.Value.Bytes()))
	if w.err != nil {
		return nil, w.err
	}
	return &provider.WriteResult{Action: "create", Version: "2", DryRun: req.DryRun}, nil
}

func (w *writerStub) Delete(_ context.Context, req provider.DeleteRequest) (*provider.WriteResult, error) {
	w.deletes = append(w.deletes, req)
	if w.err != nil {
		return nil, w.err
	}
	return &provider.WriteResult{Action: "soft-delete", Version: "4", DryRun: req.DryRun}, nil
}

func newWriterStub(t *testing.T, name string) *writerStub {
	t.Helper()
	w := &writerStub{stubReader: stubReader{name: name}}
	registerStub(t, w)
	return w
}

func runPutCmd(t *testing.T, stdin string, opts putOptions, args ...string) (string, error) {
	t.Helper()
	old := putOpts
	t.Cleanup(func() { putOpts = old })
	if opts.length == 0 {
		opts.length = 32
	}
	if opts.charset == "" {
		opts.charset = "alnum"
	}
	putOpts = opts

	var out bytes.Buffer
	putCmd.SetOut(&out)
	putCmd.SetErr(&out)
	putCmd.SetIn(strings.NewReader(stdin))
	putCmd.SetContext(context.Background())
	t.Cleanup(func() { putCmd.SetOut(nil); putCmd.SetErr(nil); putCmd.SetIn(nil) })
	err := runPut(putCmd, args)
	return out.String(), err
}

func TestPut_RequiresExactlyOneSource(t *testing.T) {
	w := newWriterStub(t, "vault")
	for _, o := range []putOptions{{}, {generate: true, stdin: true}, {generate: true, from: "vault:m@p:f"}, {from: "vault:m@p:f", stdin: true}} {
		if _, err := runPutCmd(t, "x", o, "vault:m@p:f"); err == nil || !strings.Contains(err.Error(), "exactly one of") {
			t.Errorf("opts %+v: want error", o)
		}
	}
	if len(w.puts) != 0 {
		t.Error("a write was attempted without exactly one source")
	}
}

func TestPut_StdinTrimsOneNewlineAndNeverPrintsValue(t *testing.T) {
	w := newWriterStub(t, "vault")
	out, err := runPutCmd(t, "hunter2-value\n", putOptions{stdin: true, overwrite: true}, "vault:m@p:f")
	if err != nil {
		t.Fatalf("put: %v", err)
	}
	if w.putValues[0] != "hunter2-value" {
		t.Errorf("value = %q, want the trailing newline trimmed", w.putValues[0])
	}
	if strings.Contains(out, "hunter2") {
		t.Errorf("output leaks the value: %q", out)
	}
	if !strings.Contains(out, "vault:m@p:f") || !strings.Contains(out, "version=2") {
		t.Errorf("output = %q, want ref and version", out)
	}
	if w.puts[0].Path != "m@p" || w.puts[0].Field != "f" || !w.puts[0].Overwrite {
		t.Errorf("request = %+v", w.puts[0])
	}
}

func TestPut_StdinEmptyRefused(t *testing.T) {
	w := newWriterStub(t, "vault")
	for _, in := range []string{"", "\n", "\r\n"} {
		if _, err := runPutCmd(t, in, putOptions{stdin: true}, "vault:m@p:f"); err == nil {
			t.Errorf("stdin %q: want error", in)
		}
	}
	if len(w.puts) != 0 {
		t.Error("an empty value reached the provider")
	}
}

func TestPut_GenerateHonoursLengthAndCharset(t *testing.T) {
	w := newWriterStub(t, "vault")
	if _, err := runPutCmd(t, "", putOptions{generate: true, length: 20, charset: "hex"}, "vault:m@p:f"); err != nil {
		t.Fatalf("put: %v", err)
	}
	v := w.putValues[0]
	if len(v) != 20 || strings.Trim(v, "0123456789abcdef") != "" {
		t.Errorf("generated %q, want 20 hex chars", v)
	}
}

func TestPut_FromCopiesOtherRefWithoutPrinting(t *testing.T) {
	w := newWriterStub(t, "vault")
	w.fetchValue = "copied-secret"
	for _, from := range []string{"vault:a@b:c", "{{vault:a@b:c}}"} {
		out, err := runPutCmd(t, "", putOptions{from: from}, "vault:m@p:f")
		if err != nil {
			t.Fatalf("--from %s: %v", from, err)
		}
		if strings.Contains(out, "copied-secret") {
			t.Errorf("output leaks the value: %q", out)
		}
	}
	if len(w.putValues) != 2 || w.putValues[0] != "copied-secret" || w.putValues[1] != "copied-secret" {
		t.Errorf("values = %q", w.putValues)
	}
}

func TestPut_VaultNeedsFieldAndGCPRejectsVersion(t *testing.T) {
	w := newWriterStub(t, "vault")
	if _, err := runPutCmd(t, "x", putOptions{stdin: true}, "vault:m@p"); err == nil || !strings.Contains(err.Error(), "needs a field") {
		t.Errorf("vault put without field: err = %v", err)
	}
	w2 := newWriterStub(t, "gcp")
	if _, err := runPutCmd(t, "x", putOptions{stdin: true}, "gcp:proj/s:3"); err == nil || !strings.Contains(err.Error(), "must not name a version") {
		t.Errorf("gcp put with a version: err = %v", err)
	}
	if len(w.puts)+len(w2.puts) != 0 {
		t.Error("invalid refs reached a provider")
	}
}

func TestPut_ProviderWithoutWriterRefused(t *testing.T) {
	registerStub(t, stubReader{name: "vault"})
	_, err := runPutCmd(t, "x", putOptions{stdin: true}, "vault:m@p:f")
	if err == nil || !strings.Contains(err.Error(), "does not support writes") {
		t.Fatalf("err = %v", err)
	}
	_, err = runPutCmd(t, "x", putOptions{stdin: true}, "secret:name")
	if err == nil || !strings.Contains(err.Error(), "does not support writes") {
		t.Fatalf("secret: err = %v", err)
	}
}

func TestPut_ProviderErrorIsReturned(t *testing.T) {
	w := newWriterStub(t, "gcp")
	w.err = errors.New("boom")
	out, err := runPutCmd(t, "x", putOptions{stdin: true, create: true}, "gcp:proj/s")
	if err == nil || out != "" {
		t.Fatalf("err=%v out=%q, want failure and no success line", err, out)
	}
	if !w.puts[0].Create || w.puts[0].Project != "proj" || w.puts[0].Path != "s" {
		t.Errorf("request = %+v", w.puts[0])
	}
}

func TestPut_DryRunOutputMarked(t *testing.T) {
	newWriterStub(t, "vault")
	out, err := runPutCmd(t, "x", putOptions{stdin: true, dryRun: true}, "vault:m@p:f")
	if err != nil || !strings.HasPrefix(out, "dry-run: would") {
		t.Fatalf("out=%q err=%v", out, err)
	}
}

func TestPut_StdinTrimsCRLFButKeepsLoneCR(t *testing.T) {
	w := newWriterStub(t, "vault")
	for in, want := range map[string]string{"abc\r\n": "abc", "abc\n\n": "abc\n", "abc\r": "abc\r"} {
		if _, err := runPutCmd(t, in, putOptions{stdin: true}, "vault:m@p:f"); err != nil {
			t.Fatalf("%q: %v", in, err)
		}
		if got := w.putValues[len(w.putValues)-1]; got != want {
			t.Errorf("stdin %q -> %q, want %q", in, got, want)
		}
	}
}

func TestPut_RejectsTrailingJunkAndGCPOnlyFlagsOnVault(t *testing.T) {
	w := newWriterStub(t, "vault")
	if _, err := runPutCmd(t, "x", putOptions{stdin: true}, "vault:m@p:f}}junk"); err == nil || !strings.Contains(err.Error(), "not a valid reference") {
		t.Errorf("trailing junk: err = %v", err)
	}
	if _, err := runPutCmd(t, "x", putOptions{stdin: true}, "vault:@p:f"); err == nil || !strings.Contains(err.Error(), "needs a mount and a path") {
		t.Errorf("empty mount: err = %v", err)
	}
	if _, err := runPutCmd(t, "x", putOptions{stdin: true, create: true}, "vault:m@p:f"); err == nil || !strings.Contains(err.Error(), "--create applies to gcp") {
		t.Errorf("--create on vault: err = %v", err)
	}
	if _, err := runPutCmd(t, "", putOptions{from: "vault:m@p:f}}junk"}, "vault:m@p:f"); err == nil || !strings.Contains(err.Error(), "--from") {
		t.Errorf("--from junk: err = %v", err)
	}
	if len(w.puts) != 0 {
		t.Error("a rejected ref reached the provider")
	}
}
