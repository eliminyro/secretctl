package cmd

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/eliminyro/secretctl/internal/selfupdate"
)

// updaterAt builds an updater that only ever talks to h.
func updaterAt(t *testing.T, h http.HandlerFunc, target string) (func() (*selfupdate.Updater, error), string) {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return func() (*selfupdate.Updater, error) {
		return &selfupdate.Updater{
			Version: "v1.0.0",
			Target:  target,
			Stamp:   filepath.Join(t.TempDir(), "last-check"),
			APIBase: srv.URL, DownloadBase: srv.URL,
		}, nil
	}, srv.URL
}

func TestUpdateCommand(t *testing.T) {
	errBuild := errors.New("no binary")
	failingLookup, address := updaterAt(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}, "")
	current, _ := updaterAt(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"tag_name":"v1.0.0"}`))
	}, "")
	noBinary := func() (*selfupdate.Updater, error) { return nil, errBuild }

	tests := []struct {
		name   string
		build  func() (*selfupdate.Updater, error)
		args   []string
		stdout string
		fails  string // exact error, "" for success
	}{
		{"manual current", current, []string{}, "secretctl is already at v1.0.0.\n", ""},
		{"scheduled current", current, []string{"--scheduled"}, "", ""},
		{"manual lookup failure", failingLookup, []string{}, "",
			"looking up the latest release of eliminyro/secretctl: GET " + address +
				"/repos/eliminyro/secretctl/releases/latest: unexpected status 500 Internal Server Error"},
		{"scheduled lookup failure", failingLookup, []string{"--scheduled"}, "", ""},
		{"manual without a binary", noBinary, []string{}, "", errBuild.Error()},
		{"scheduled without a binary", noBinary, []string{"--scheduled"}, "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			c := newUpdateCmd(tt.build)
			c.SetArgs(tt.args)
			c.SetOut(&stdout)
			c.SetErr(&stderr)

			got := ""
			if err := c.Execute(); err != nil {
				got = err.Error()
			}
			if got != tt.fails {
				t.Fatalf("err = %q, want %q", got, tt.fails)
			}
			if stdout.String() != tt.stdout {
				t.Errorf("stdout = %q, want %q", stdout.String(), tt.stdout)
			}
			if tt.fails == "" && stderr.Len() != 0 {
				t.Errorf("stderr = %q, want silence", stderr.String())
			}
		})
	}
}

// A signal has to cancel the run, or the temp dir stays behind.
func TestUpdateSignal(t *testing.T) {
	// Without this, missing wiring would let SIGTERM kill the test process.
	caught := make(chan os.Signal, 1)
	signal.Notify(caught, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(caught)

	tests := []struct {
		name string
		sig  syscall.Signal
		args []string
		want error
	}{
		{"manual, terminate", syscall.SIGTERM, []string{}, context.Canceled},
		{"scheduled, terminate", syscall.SIGTERM, []string{"--scheduled"}, nil},
		{"manual, interrupt", syscall.SIGINT, []string{}, context.Canceled},
		{"manual, hangup", syscall.SIGHUP, []string{}, context.Canceled},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			target := filepath.Join(dir, "secretctl")
			if err := os.WriteFile(target, []byte("OLD"), 0o755); err != nil {
				t.Fatal(err)
			}
			var downloads atomic.Int32 // the handler can outlive the cancelled request
			handler := func(w http.ResponseWriter, r *http.Request) {
				if strings.HasSuffix(r.URL.Path, "/latest") {
					_, _ = w.Write([]byte(`{"tag_name":"v1.1.0","published_at":"2020-01-01T00:00:00Z"}`))
					return
				}
				downloads.Add(1)
				if err := syscall.Kill(os.Getpid(), tt.sig); err != nil {
					t.Error(err)
				}
				select {
				case <-r.Context().Done():
				case <-time.After(3 * time.Second):
					t.Error("the signal did not cancel the download")
				}
				w.WriteHeader(http.StatusInternalServerError)
			}
			build, _ := updaterAt(t, handler, target)
			c := newUpdateCmd(build)
			var stdout, stderr bytes.Buffer
			c.SetArgs(tt.args)
			c.SetOut(&stdout)
			c.SetErr(&stderr)

			err := c.Execute()
			if !errors.Is(err, tt.want) || errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("err = %v, want %v", err, tt.want)
			}
			if stdout.Len() != 0 {
				t.Errorf("stdout = %q, want empty", stdout.String())
			}
			if n := downloads.Load(); n != 1 {
				t.Errorf("downloads = %d, want 1", n)
			}
			if got, err := os.ReadFile(target); err != nil || string(got) != "OLD" {
				t.Errorf("target = %q, %v; want OLD", got, err)
			}
			if left, err := os.ReadDir(dir); err != nil || len(left) != 1 {
				t.Errorf("beside the target: %v, %v; want only the binary", left, err)
			}
			// Drain, so the next case cannot see this one's signal.
			select {
			case <-caught:
			case <-time.After(3 * time.Second):
				t.Error("the signal was never delivered")
			}
		})
	}
}

// ~/.cache/secretctl holds the Vault token and tooling treats it as a secret store.
func TestUpdateStampLocation(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CACHE_HOME", filepath.Join(home, "cache"))
	cache, err := os.UserCacheDir()
	if err != nil {
		t.Fatal(err)
	}

	u, err := runningUpdater()
	if err != nil {
		t.Fatal(err)
	}
	got := []string{u.Version, u.APIBase, u.DownloadBase, u.Stamp}
	want := []string{Version, selfupdate.APIBase, selfupdate.DownloadBase,
		filepath.Join(cache, "secretctl-update", "last-check")}
	if !slices.Equal(got, want) {
		t.Errorf("version, API, download, stamp = %q, want %q", got, want)
	}
}
