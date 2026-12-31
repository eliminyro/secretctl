package selfupdate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	newTag     = "v1.2.0"
	latestPath = "/repos/eliminyro/secretctl/releases/latest"
	assetRoot  = "/eliminyro/secretctl/releases/download/"
)

func script(body string) []byte { return []byte("#!/bin/sh\n" + body + "\n") }

// goodBinary answers `version` the way a released secretctl does.
func goodBinary(tag string) []byte {
	return script(`[ "$1" = version ] && echo "secretctl ` + tag + `"`)
}

func assetName() string { return "secretctl_" + runtime.GOOS + "_" + runtime.GOARCH }

func sumLine(body []byte, name string) []byte {
	sum := sha256.Sum256(body)
	return []byte(hex.EncodeToString(sum[:]) + "  " + name + "\n")
}

// fakeRelease stands in for GitHub and the one release on it.
type fakeRelease struct {
	tag, publishedAt string
	assets           map[string][]byte
	status           map[string]int // exact path to a forced status
	views, downloads int
	headers          []http.Header
	onView           func()
	onDownload       func()
}

func goodRelease() *fakeRelease {
	bin := goodBinary(newTag)
	return &fakeRelease{
		tag:         newTag,
		publishedAt: ago(30 * 24 * time.Hour),
		assets:      map[string][]byte{assetName(): bin, checksumsAsset: sumLine(bin, assetName())},
		status:      map[string]int{},
	}
}

func ago(d time.Duration) string { return time.Now().Add(-d).UTC().Format(time.RFC3339) }

func (f *fakeRelease) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.headers = append(f.headers, r.Header.Clone())
	if code, ok := f.status[r.URL.Path]; ok {
		w.WriteHeader(code)
		return
	}
	if r.URL.Path == latestPath {
		f.views++
		if f.onView != nil {
			f.onView()
		}
		// GitHub's own key names.
		_ = json.NewEncoder(w).Encode(map[string]string{"tag_name": f.tag, "published_at": f.publishedAt})
		return
	}
	name, ok := strings.CutPrefix(r.URL.Path, assetRoot+f.tag+"/")
	body, found := f.assets[name]
	if !ok || !found {
		http.NotFound(w, r)
		return
	}
	f.downloads++
	if f.onDownload != nil {
		f.onDownload()
	}
	_, _ = w.Write(body)
}

func serve(t *testing.T, h http.Handler) string {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv.URL
}

func newUpdater(t *testing.T, f *fakeRelease, version string) *Updater {
	t.Helper()
	target := filepath.Join(t.TempDir(), "secretctl")
	if err := os.WriteFile(target, []byte("OLD"), 0o755); err != nil {
		t.Fatal(err)
	}
	base := serve(t, f)
	return &Updater{
		Version:      version,
		Target:       target,
		Stamp:        filepath.Join(t.TempDir(), "state", "last-check"),
		APIBase:      base,
		DownloadBase: base,
	}
}

func names(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}

// assertTarget checks the installed bytes and that nothing else was left beside them.
func assertTarget(t *testing.T, u *Updater, want []byte) {
	t.Helper()
	got, err := os.ReadFile(u.Target)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Errorf("target = %q, want %q", got, want)
	}
	entries, err := os.ReadDir(filepath.Dir(u.Target))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Errorf("leftovers beside the target: %v", entries)
	}
}

func setStampAge(t *testing.T, u *Updater, age time.Duration) {
	t.Helper()
	setAge(t, u.Stamp, age)
}

func setAge(t *testing.T, path string, age time.Duration) {
	t.Helper()
	if _, err := os.Stat(path); err != nil {
		if err := writeStamp(path, ""); err != nil {
			t.Fatal(err)
		}
	}
	at := time.Now().Add(-age)
	if err := os.Chtimes(path, at, at); err != nil {
		t.Fatal(err)
	}
}

func TestInstall(t *testing.T) {
	tests := []struct {
		name, running string
		run           func(*Updater, context.Context) (string, error)
	}{
		{"manual", "v1.1.0", (*Updater).Update},
		{"scheduled", "v1.1.0", (*Updater).Scheduled},
		// A withdrawn release: latest is older than what is running.
		{"manual rollback", "v1.3.0", (*Updater).Update},
		{"scheduled rollback", "v1.3.0", (*Updater).Scheduled},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := goodRelease()
			u := newUpdater(t, f, tt.running)
			f.onView = func() {
				if _, err := os.Stat(u.Stamp); tt.name == "scheduled" && err != nil {
					t.Errorf("not stamped before the lookup: %v", err)
				}
			}
			beside := false
			f.onDownload = func() {
				beside = beside || slices.ContainsFunc(names(t, filepath.Dir(u.Target)),
					func(n string) bool { return strings.HasPrefix(n, tmpPrefix) })
			}
			oldInode := filepath.Join(t.TempDir(), "old")
			if err := os.Link(u.Target, oldInode); err != nil {
				t.Fatal(err)
			}

			line, err := tt.run(u, context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if want := "secretctl updated " + tt.running + " → v1.2.0."; line != want {
				t.Errorf("line = %q, want %q", line, want)
			}
			assertTarget(t, u, f.assets[assetName()])
			if got, err := os.ReadFile(oldInode); err != nil || string(got) != "OLD" {
				t.Errorf("old binary rewritten in place: %q, %v", got, err)
			}
			if !beside {
				t.Error("not downloaded beside the target, so the rename may cross filesystems")
			}
			st, err := os.Stat(u.Target)
			if err != nil {
				t.Fatal(err)
			}
			if st.Mode().Perm() != 0o755 {
				t.Errorf("mode = %v, want 0755", st.Mode().Perm())
			}
			if _, err := os.Stat(u.Stamp); err != nil {
				t.Errorf("stamp: %v", err)
			}
		})
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestRequestsAreBounded(t *testing.T) {
	for name, run := range map[string]func(*Updater, context.Context) (string, error){
		"manual":    (*Updater).Update,
		"scheduled": (*Updater).Scheduled,
	} {
		t.Run(name, func(t *testing.T) {
			u := newUpdater(t, goodRelease(), "v1.1.0")
			var bounded []bool
			u.transport = roundTrip(func(r *http.Request) (*http.Response, error) {
				_, ok := r.Context().Deadline()
				bounded = append(bounded, ok)
				return http.DefaultTransport.RoundTrip(r)
			})
			if _, err := run(u, context.Background()); err != nil {
				t.Fatal(err)
			}
			if want := []bool{true, true, true}; !slices.Equal(bounded, want) {
				t.Errorf("requests with a deadline = %v, want %v", bounded, want)
			}
		})
	}
}

func TestInterruptedInstall(t *testing.T) {
	f := goodRelease()
	u := newUpdater(t, f, "v1.1.0")
	beside := filepath.Dir(u.Target)
	stale, fresh := filepath.Join(beside, tmpPrefix+"stale"), filepath.Join(beside, tmpPrefix+"fresh")
	// The sweep runs in a shared bin directory: old neighbours are not ours.
	neighbour := filepath.Join(beside, "other-tool")
	for dir, age := range map[string]time.Duration{stale: 2 * time.Hour, fresh: time.Minute, neighbour: 2 * time.Hour} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		at := time.Now().Add(-age)
		if err := os.Chtimes(dir, at, at); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f.onDownload = cancel

	_, err := u.Update(ctx)
	if !errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("err = %v, want a cancellation", err)
	}
	if got, err := os.ReadFile(u.Target); err != nil || string(got) != "OLD" {
		t.Errorf("target = %q, %v; want OLD", got, err)
	}
	for path, want := range map[string]bool{stale: false, fresh: true, neighbour: true} {
		if _, err := os.Stat(path); (err == nil) != want {
			t.Errorf("%s: exists = %v, want %v", filepath.Base(path), err == nil, want)
		}
	}
	// The interrupted run's own temp dir is gone too.
	want := []string{filepath.Base(fresh), "other-tool", "secretctl"}
	if got := names(t, beside); !slices.Equal(got, want) {
		t.Errorf("beside the target: %v, want %v", got, want)
	}
}

func TestFailedInstallKeepsOldBinary(t *testing.T) {
	// withBinary publishes bin with a matching checksum.
	withBinary := func(bin []byte) func(*fakeRelease) {
		return func(f *fakeRelease) {
			f.assets[assetName()] = bin
			f.assets[checksumsAsset] = sumLine(bin, assetName())
		}
	}
	tests := []struct {
		name   string
		mutate func(*fakeRelease)
		want   error
	}{
		{"tampered binary", func(f *fakeRelease) { f.assets[assetName()] = goodBinary("v6.6.6") }, errChecksum},
		{"no checksum for platform", func(f *fakeRelease) {
			f.assets[checksumsAsset] = sumLine(f.assets[assetName()], "secretctl_plan9_386")
		}, errNoChecksum},
		{"wrong version reported", withBinary(goodBinary("v1.1.9")), errSmoke},
		{"right output but non-zero exit", withBinary(script("echo secretctl " + newTag + "; exit 1")), errSmoke},
		{"asset missing", func(f *fakeRelease) { delete(f.assets, assetName()) }, errStatus},
		{"checksums missing", func(f *fakeRelease) { delete(f.assets, checksumsAsset) }, errStatus},
		{"oversized asset", withBinary(make([]byte, maxAsset+1)), errTooLarge},
		{"oversized checksums", func(f *fakeRelease) {
			f.assets[checksumsAsset] = append(f.assets[checksumsAsset], make([]byte, maxMetadata)...)
		}, errTooLarge},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := goodRelease()
			tt.mutate(f)
			u := newUpdater(t, f, "v1.1.0")

			line, err := u.Update(context.Background())
			if !errors.Is(err, tt.want) || line != "" {
				t.Errorf("Update = %q, %v; want error %v", line, err, tt.want)
			}
			assertTarget(t, u, []byte("OLD"))
			if _, err := os.Stat(u.Stamp); !os.IsNotExist(err) {
				t.Errorf("a failed manual update must not reset the throttle: %v", err)
			}
		})
	}
}

func TestTamperedBinaryIsNeverRun(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "ran")
	f := goodRelease()
	f.assets[assetName()] = script("echo > " + marker)
	u := newUpdater(t, f, "v1.1.0")

	if _, err := u.Update(context.Background()); !errors.Is(err, errChecksum) {
		t.Errorf("err = %v, want %v", err, errChecksum)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Errorf("the unverified binary was executed: %v", err)
	}
}

// Real binaries are far larger than the cap on release data.
func TestLargeBinaryInstalls(t *testing.T) {
	f := goodRelease()
	bin := append(goodBinary(newTag), bytes.Repeat([]byte("#\n"), maxMetadata)...)
	f.assets[assetName()] = bin
	f.assets[checksumsAsset] = sumLine(bin, assetName())
	u := newUpdater(t, f, "v1.1.0")

	if _, err := u.Update(context.Background()); err != nil {
		t.Fatal(err)
	}
	assertTarget(t, u, bin)
}

// T11: valid JSON, so only the size cap can refuse it.
func TestOversizedReleaseData(t *testing.T) {
	u := newUpdater(t, goodRelease(), "v1.1.0")
	u.APIBase = serve(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"tag_name":"v1.2.0"}` + strings.Repeat(" ", maxMetadata)))
	}))

	if _, err := u.Update(context.Background()); !errors.Is(err, errTooLarge) {
		t.Errorf("err = %v, want %v", err, errTooLarge)
	}
	assertTarget(t, u, []byte("OLD"))
}

func TestSmokeTestEnvironment(t *testing.T) {
	t.Setenv("SECRETCTL_TEST_MARKER", "resolved-value")
	f := goodRelease()
	bin := script(`[ -z "$SECRETCTL_TEST_MARKER" ] && echo "secretctl ` + newTag + `"`)
	f.assets[assetName()] = bin
	f.assets[checksumsAsset] = sumLine(bin, assetName())
	u := newUpdater(t, f, "v1.1.0")

	if _, err := u.Update(context.Background()); err != nil {
		t.Fatalf("the smoke test saw the environment: %v", err)
	}
}

func TestCheckOutcome(t *testing.T) {
	noisy := goodRelease()
	noisy.assets[assetName()] = script("printf 'first\\nsecond\\n' >&2; exit 1")
	noisy.assets[checksumsAsset] = sumLine(noisy.assets[assetName()], assetName())
	down := goodRelease()
	down.status[latestPath] = http.StatusInternalServerError

	tests := []struct {
		name    string
		release *fakeRelease
		outcome func(u *Updater) string
	}{
		{"installed", goodRelease(), func(*Updater) string { return "ok" }},
		{"lookup failed", down, func(u *Updater) string {
			return "looking up the latest release of eliminyro/secretctl: GET " + u.APIBase + latestPath +
				": unexpected status 500 Internal Server Error"
		}},
		{"multi-line error", noisy, func(*Updater) string {
			return "installing v1.2.0: smoke test failed: exit status 1: first second"
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			u := newUpdater(t, tt.release, "v1.1.0")
			var said []string
			u.Debugf = func(format string, a ...any) { said = append(said, fmt.Sprintf(format, a...)) }
			_, _ = u.Scheduled(context.Background())

			got, err := os.ReadFile(u.Stamp)
			if want := tt.outcome(u) + "\n"; err != nil || string(got) != want {
				t.Errorf("last-check = %q, %v; want %q", got, err, want)
			}

			setStampAge(t, u, time.Hour)
			said = nil
			_, _ = u.Scheduled(context.Background())
			want := []string{"scheduled update: skipped, last check 1h0m0s ago: " + tt.outcome(u)}
			if !slices.Equal(said, want) {
				t.Errorf("debug = %q, want %q", said, want)
			}
			if err := ClaimStart(u.Stamp); err == nil || err.Error() != "last check 1h0m0s ago: "+tt.outcome(u) {
				t.Errorf("ClaimStart = %v", err)
			}
		})
	}
}

func TestClaimStartReportsAStartWithoutAResult(t *testing.T) {
	stamp := filepath.Join(t.TempDir(), "last-check")
	setAge(t, startStamp(stamp), time.Hour)

	if err := ClaimStart(stamp); err == nil || err.Error() != "started 1h0m0s ago" {
		t.Errorf("ClaimStart = %v, want started 1h0m0s ago", err)
	}
}

// Without HOME and XDG_CACHE_HOME there is no stamp path.
func TestNoStampPathWritesNothing(t *testing.T) {
	for name, run := range map[string]func(*Updater, context.Context) (string, error){
		"manual":    (*Updater).Update,
		"scheduled": (*Updater).Scheduled,
	} {
		t.Run(name, func(t *testing.T) {
			u := newUpdater(t, goodRelease(), "v1.1.0")
			u.Stamp = ""
			cwd := t.TempDir()
			t.Chdir(cwd)

			if _, err := run(u, context.Background()); err != nil {
				t.Fatal(err)
			}
			if got := names(t, cwd); len(got) != 0 {
				t.Errorf("created in the working directory: %v", got)
			}
		})
	}
}

func TestStampWrites(t *testing.T) {
	t.Run("symlink is replaced, not followed", func(t *testing.T) {
		dir := t.TempDir()
		victim, stamp := filepath.Join(dir, "victim"), filepath.Join(dir, "last-check")
		if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(victim, stamp); err != nil {
			t.Fatal(err)
		}

		if err := writeStamp(stamp, "ok\n"); err != nil {
			t.Fatal(err)
		}
		if got, err := os.ReadFile(victim); err != nil || string(got) != "keep" {
			t.Errorf("symlink target = %q, %v; want keep", got, err)
		}
		if st, err := os.Lstat(stamp); err != nil || !st.Mode().IsRegular() {
			t.Errorf("stamp = %v, %v; want a regular file", st, err)
		}
	})

	t.Run("failure leaves nothing behind", func(t *testing.T) {
		dir := t.TempDir()
		stamp := filepath.Join(dir, "last-check")
		if err := os.Mkdir(stamp, 0o700); err != nil {
			t.Fatal(err)
		}

		if err := writeStamp(stamp, "ok\n"); err == nil {
			t.Fatal("wrote over a directory")
		}
		if got := names(t, dir); !slices.Equal(got, []string{"last-check"}) {
			t.Errorf("left behind: %v", got)
		}
	})
}

func TestTruncatedDownload(t *testing.T) {
	f := goodRelease()
	u := newUpdater(t, f, "v1.1.0")
	u.DownloadBase = serve(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "1000")
		_, _ = w.Write([]byte("#!/bin/sh"))
	}))

	if _, err := u.Update(context.Background()); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("err = %v, want %v", err, io.ErrUnexpectedEOF)
	}
	assertTarget(t, u, []byte("OLD"))
}

func TestHTTPStatusErrors(t *testing.T) {
	const limit = ", possibly GitHub's rate limit: try again later"
	tests := []struct {
		code int
		want string
	}{
		{http.StatusNotFound, "404 Not Found"},
		{http.StatusForbidden, "403 Forbidden" + limit},
		{http.StatusTooManyRequests, "429 Too Many Requests" + limit},
		{http.StatusInternalServerError, "500 Internal Server Error"},
		// A success status that carries no release must not be parsed as one.
		{http.StatusAccepted, "202 Accepted"},
	}
	for _, tt := range tests {
		t.Run(strconv.Itoa(tt.code), func(t *testing.T) {
			f := goodRelease()
			f.status[latestPath] = tt.code
			u := newUpdater(t, f, "v1.1.0")

			_, err := u.Update(context.Background())
			want := "looking up the latest release of eliminyro/secretctl: GET " +
				u.APIBase + latestPath + ": unexpected status " + tt.want
			if err == nil || err.Error() != want {
				t.Errorf("err = %v, want %q", err, want)
			}
		})
	}
}

// The repo is public: a token in the environment must never leave the machine.
func TestRequestsCarryNoCredentials(t *testing.T) {
	t.Setenv("GH_TOKEN", "gh-placeholder")
	t.Setenv("GITHUB_TOKEN", "github-placeholder")
	f := goodRelease()
	u := newUpdater(t, f, "v1.1.0")

	if _, err := u.Update(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(f.headers) != 3 {
		t.Fatalf("requests = %d, want 3", len(f.headers))
	}
	for _, h := range f.headers {
		if h.Get("Authorization") != "" || h.Get("User-Agent") != "secretctl" {
			t.Errorf("headers = %v, want no Authorization and User-Agent secretctl", h)
		}
	}
	if got, want := f.headers[0].Get("Accept"), "application/vnd.github+json"; got != want {
		t.Errorf("lookup Accept = %q, want %q", got, want)
	}
}

func TestRedirects(t *testing.T) {
	// GitHub serves assets through a redirect.
	t.Run("followed", func(t *testing.T) {
		f := goodRelease()
		u := newUpdater(t, f, "v1.1.0")
		assets := u.DownloadBase
		u.DownloadBase = serve(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, assets+r.URL.Path, http.StatusFound)
		}))

		if _, err := u.Update(context.Background()); err != nil {
			t.Fatal(err)
		}
		assertTarget(t, u, f.assets[assetName()])
	})

	t.Run("failure names the requested address", func(t *testing.T) {
		gone := httptest.NewServer(nil)
		gone.Close()
		u := newUpdater(t, goodRelease(), "v1.1.0")
		u.DownloadBase = serve(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, gone.URL+"/signed?sig=abc", http.StatusFound)
		}))

		_, err := u.Update(context.Background())
		want := "installing v1.2.0: GET " + u.DownloadBase + assetRoot + newTag + "/" + assetName() + ": "
		if err == nil || !strings.HasPrefix(err.Error(), want) || strings.Contains(err.Error(), "sig=") {
			t.Errorf("err = %v, want prefix %q and no signed query", err, want)
		}
	})

	t.Run("loop ends", func(t *testing.T) {
		u := newUpdater(t, goodRelease(), "v1.1.0")
		hops := 0
		u.APIBase = serve(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hops++
			http.Redirect(w, r, r.URL.Path, http.StatusFound)
		}))

		if _, err := u.Update(context.Background()); !errors.Is(err, errRedirects) {
			t.Errorf("err = %v, want %v", err, errRedirects)
		}
		if hops != 10 {
			t.Errorf("requests = %d, want 10", hops)
		}
	})

	t.Run("https to http refused", func(t *testing.T) {
		f := goodRelease()
		u := newUpdater(t, f, "v1.1.0")
		plain := u.DownloadBase
		secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, plain+r.URL.Path, http.StatusFound)
		}))
		t.Cleanup(secure.Close)
		u.DownloadBase = secure.URL
		u.transport = secure.Client().Transport

		if _, err := u.Update(context.Background()); !errors.Is(err, errDowngrade) {
			t.Errorf("err = %v, want %v", err, errDowngrade)
		}
		if f.downloads != 0 {
			t.Errorf("plain http served %d downloads, want none", f.downloads)
		}
		assertTarget(t, u, []byte("OLD"))
	})
}

func TestPrereleaseNeverChecks(t *testing.T) {
	f := goodRelease()
	u := newUpdater(t, f, "v1.2.0-rc1")

	if _, err := u.Scheduled(context.Background()); err != nil || len(f.headers) != 0 {
		t.Errorf("err = %v with %d requests, want neither", err, len(f.headers))
	}
}

func TestChildStillChecksAfterClaim(t *testing.T) {
	f := goodRelease()
	u := newUpdater(t, f, "v1.1.0")
	if err := ClaimStart(u.Stamp); err != nil {
		t.Fatal(err)
	}

	if _, err := u.Scheduled(context.Background()); err != nil {
		t.Fatal(err)
	}
	assertTarget(t, u, f.assets[assetName()])
}

func TestBadTagIsNeverDownloaded(t *testing.T) {
	for _, tag := range []string{"", "v1.2", "1.2.0", "v1.2.0-rc1", "../v1.2.0", "v1.2.0/../../x"} {
		t.Run(fmt.Sprintf("%q", tag), func(t *testing.T) {
			f := goodRelease()
			f.tag = tag
			u := newUpdater(t, f, "v1.1.0")

			if _, err := u.Update(context.Background()); !errors.Is(err, errBadTag) {
				t.Errorf("err = %v, want %v", err, errBadTag)
			}
			if len(f.headers) != 1 {
				t.Errorf("requests = %d, want only the lookup", len(f.headers))
			}
		})
	}
}

func TestReleaseAge(t *testing.T) {
	tests := []struct {
		name, publishedAt string
		wantScheduled     error
	}{
		{"too young", ago(2 * time.Hour), errTooYoung},
		{"old enough", ago(4 * time.Hour), nil},
		{"missing", "", errPublishTime},
		{"unparseable", "yesterday", errPublishTime},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := goodRelease()
			f.publishedAt = tt.publishedAt

			u := newUpdater(t, f, "v1.1.0")
			if _, err := u.Scheduled(context.Background()); !errors.Is(err, tt.wantScheduled) {
				t.Errorf("scheduled err = %v, want %v", err, tt.wantScheduled)
			}
			want := []byte("OLD")
			if tt.wantScheduled == nil {
				want = f.assets[assetName()]
			}
			assertTarget(t, u, want)

			manual := newUpdater(t, f, "v1.1.0")
			if _, err := manual.Update(context.Background()); err != nil {
				t.Fatalf("manual: %v", err)
			}
			assertTarget(t, manual, f.assets[assetName()])
		})
	}
}

func TestDevBuild(t *testing.T) {
	f := goodRelease()
	u := newUpdater(t, f, devVersion)

	line, err := u.Scheduled(context.Background())
	if line != "" || err != nil || f.views != 0 {
		t.Errorf("Scheduled = %q, %v with %d lookups; want nothing", line, err, f.views)
	}
	assertTarget(t, u, []byte("OLD"))
	if _, err := os.Stat(u.Stamp); !os.IsNotExist(err) {
		t.Errorf("stamp written by a dev build: %v", err)
	}

	if _, err := u.Update(context.Background()); err != nil {
		t.Fatal(err)
	}
	assertTarget(t, u, f.assets[assetName()])
}

func TestScheduledThrottle(t *testing.T) {
	t.Run("failed lookup is not retried", func(t *testing.T) {
		f := goodRelease()
		f.status[latestPath] = http.StatusInternalServerError
		u := newUpdater(t, f, "v1.1.0")

		if _, err := u.Scheduled(context.Background()); !errors.Is(err, errStatus) {
			t.Fatalf("err = %v, want %v", err, errStatus)
		}
		if line, err := u.Scheduled(context.Background()); line != "" || err != nil {
			t.Errorf("second run = %q, %v; want nothing", line, err)
		}
		if len(f.headers) != 1 {
			t.Errorf("lookups = %d, want 1", len(f.headers))
		}
	})

	tests := []struct {
		name  string
		age   time.Duration
		views int
	}{
		{"within a day", 23 * time.Hour, 0},
		{"dated far in the future", -48 * time.Hour, 1},
		{"a few minutes ahead", -5 * time.Minute, 0},
		// Two runs, one lookup: the expired stamp has to be refreshed.
		{"older than a day", 25 * time.Hour, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := goodRelease()
			f.tag = "v1.1.0"
			u := newUpdater(t, f, "v1.1.0")
			setStampAge(t, u, tt.age)

			for range 2 {
				if _, err := u.Scheduled(context.Background()); err != nil {
					t.Fatal(err)
				}
			}
			if f.views != tt.views {
				t.Errorf("lookups = %d, want %d", f.views, tt.views)
			}
		})
	}
}

func TestUpdateWhenCurrent(t *testing.T) {
	f := goodRelease()
	u := newUpdater(t, f, newTag)
	setStampAge(t, u, time.Hour)
	setAge(t, startStamp(u.Stamp), 48*time.Hour)

	line, err := u.Update(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if want := "secretctl is already at v1.2.0."; line != want {
		t.Errorf("line = %q, want %q", line, want)
	}
	if f.views != 1 || f.downloads != 0 {
		t.Errorf("lookups, downloads = %d, %d; want 1, 0", f.views, f.downloads)
	}
	for _, path := range []string{u.Stamp, startStamp(u.Stamp)} {
		st, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if age := time.Since(st.ModTime()); age > time.Minute {
			t.Errorf("%s is %s old, want it refreshed", filepath.Base(path), age)
		}
	}
}

func TestResolveVersion(t *testing.T) {
	tests := []struct{ stamped, module, want string }{
		{"v1.0.0", "v9.9.9", "v1.0.0"},
		{"dev", "v1.2.0", "v1.2.0"},
		{"dev", "(devel)", "dev"},
		{"dev", "", "dev"},
		{"dev", "v1.2.0+dirty", "dev"},
		{"dev", "v1.2.1-0.20261231120000-abcdef123456", "dev"},
	}
	for _, tt := range tests {
		if got := ResolveVersion(tt.stamped, tt.module); got != tt.want {
			t.Errorf("ResolveVersion(%q, %q) = %q, want %q", tt.stamped, tt.module, got, tt.want)
		}
	}
}

func TestFailureMessages(t *testing.T) {
	hung := serve(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
		}
	}))
	lookup := func(ctx context.Context, _ string) error {
		return (&Updater{}).get(ctx, hung, "", maxMetadata, io.Discard)
	}
	smoke := func(ctx context.Context, path string) error { return smokeTest(ctx, path, newTag) }
	cancelled := func() (context.Context, context.CancelFunc) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		return ctx, cancel
	}
	short := func() (context.Context, context.CancelFunc) {
		return withTimeout(context.Background(), 50*time.Millisecond)
	}
	long := func() (context.Context, context.CancelFunc) {
		return context.WithCancel(context.Background())
	}

	tests := []struct {
		name, body string
		ctx        func() (context.Context, context.CancelFunc)
		run        func(context.Context, string) error
		want       string
		is         error
	}{
		{"request timeout", "", short, lookup,
			"GET " + hung + ": timed out after 50ms: context deadline exceeded", context.DeadlineExceeded},
		{"request cancelled", "", cancelled, lookup, "GET " + hung + ": context canceled", context.Canceled},
		{"smoke timeout", "exec /bin/sleep 5", short, smoke,
			"smoke test failed: timed out after 50ms: context deadline exceeded", context.DeadlineExceeded},
		{"smoke stderr", "echo ' bad CPU type ' >&2; exit 1", long, smoke,
			"smoke test failed: exit status 1: bad CPU type", errSmoke},
		{"smoke silent failure", "exit 1", long, smoke, "smoke test failed: exit status 1", errSmoke},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "bin")
			if err := os.WriteFile(path, script(tt.body), 0o755); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := tt.ctx()
			defer cancel()

			err := tt.run(ctx, path)
			if err == nil || err.Error() != tt.want {
				t.Fatalf("err = %v, want %q", err, tt.want)
			}
			if !errors.Is(err, tt.is) {
				t.Errorf("err = %v, want it to wrap %v", err, tt.is)
			}
		})
	}
}
