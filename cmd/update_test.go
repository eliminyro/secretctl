package cmd

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/eliminyro/secretctl/internal/selfupdate"
)

func TestUpdateCommand(t *testing.T) {
	errGh := errors.New("not logged in")
	lookup := func(out string, err error) func() (*selfupdate.Updater, error) {
		return func() (*selfupdate.Updater, error) {
			return &selfupdate.Updater{
				Version: "v1.0.0",
				Stamp:   filepath.Join(t.TempDir(), "last-check"),
				Gh:      func(context.Context, ...string) ([]byte, error) { return []byte(out), err },
			}, nil
		}
	}
	failingLookup := lookup("", errGh)
	current := lookup(`{"tagName":"v1.0.0"}`, nil)
	noBinary := func() (*selfupdate.Updater, error) { return nil, errGh }

	tests := []struct {
		name   string
		build  func() (*selfupdate.Updater, error)
		args   []string
		stdout string
		want   error
	}{
		{"manual current", current, []string{}, "secretctl is already at v1.0.0.\n", nil},
		{"scheduled current", current, []string{"--scheduled"}, "", nil},
		{"manual lookup failure", failingLookup, []string{}, "", errGh},
		{"scheduled lookup failure", failingLookup, []string{"--scheduled"}, "", nil},
		{"manual without a binary", noBinary, []string{}, "", errGh},
		{"scheduled without a binary", noBinary, []string{"--scheduled"}, "", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			c := newUpdateCmd(tt.build)
			c.SetArgs(tt.args)
			c.SetOut(&stdout)
			c.SetErr(&stderr)

			if err := c.Execute(); !errors.Is(err, tt.want) {
				t.Fatalf("err = %v, want %v", err, tt.want)
			}
			if stdout.String() != tt.stdout {
				t.Errorf("stdout = %q, want %q", stdout.String(), tt.stdout)
			}
			if tt.want == nil && stderr.Len() != 0 {
				t.Errorf("stderr = %q, want silence", stderr.String())
			}
		})
	}
}

// A signal has to cancel the run, or the temp dir stays and gh is orphaned.
func TestUpdateSignal(t *testing.T) {
	// Without this, missing wiring would let SIGTERM kill the test process.
	caught := make(chan os.Signal, 1)
	signal.Notify(caught, syscall.SIGTERM)
	defer signal.Stop(caught)

	tests := []struct {
		name string
		args []string
		want error
	}{
		{"manual", []string{}, context.Canceled},
		{"scheduled", []string{"--scheduled"}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			target := filepath.Join(dir, "secretctl")
			if err := os.WriteFile(target, []byte("OLD"), 0o755); err != nil {
				t.Fatal(err)
			}
			downloads := 0
			gh := func(ctx context.Context, args ...string) ([]byte, error) {
				if args[1] == "view" {
					return []byte(`{"tagName":"v1.1.0","publishedAt":"2020-01-01T00:00:00Z"}`), nil
				}
				downloads++
				if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
					t.Fatal(err)
				}
				select {
				case <-ctx.Done():
					return nil, context.Cause(ctx)
				case <-time.After(3 * time.Second):
					t.Error("SIGTERM did not cancel the download")
					return nil, errors.New("not cancelled")
				}
			}
			c := newUpdateCmd(func() (*selfupdate.Updater, error) {
				return &selfupdate.Updater{
					Version: "v1.0.0",
					Target:  target,
					Stamp:   filepath.Join(t.TempDir(), "last-check"),
					Gh:      gh,
				}, nil
			})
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
			if downloads != 1 {
				t.Errorf("downloads = %d, want 1", downloads)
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
				t.Error("SIGTERM was never delivered")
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
	if want := filepath.Join(cache, "secretctl-update", "last-check"); u.Stamp != want {
		t.Errorf("stamp = %q, want %q", u.Stamp, want)
	}
}
