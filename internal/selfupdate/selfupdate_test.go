package selfupdate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

const newTag = "v1.2.0"

var errGh = errors.New("gh failed")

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

// fakeRelease stands in for gh and the one release it can see.
type fakeRelease struct {
	tag, publishedAt string
	assets           map[string][]byte
	viewErr, dlErr   error
	views, downloads int
	onView           func()
	onDownload       func()
	dlDir            string
	viewLimit        time.Duration // time left on the call's context
	dlLimit          time.Duration
}

func timeLeft(ctx context.Context) time.Duration {
	if deadline, ok := ctx.Deadline(); ok {
		return time.Until(deadline)
	}
	return 0
}

func goodRelease() *fakeRelease {
	bin := goodBinary(newTag)
	return &fakeRelease{
		tag:         newTag,
		publishedAt: ago(30 * 24 * time.Hour),
		assets:      map[string][]byte{assetName(): bin, checksumsAsset: sumLine(bin, assetName())},
	}
}

func ago(d time.Duration) string { return time.Now().Add(-d).UTC().Format(time.RFC3339) }

func flagValues(args []string, flag string) []string {
	var out []string
	for i := 0; i+1 < len(args); i++ {
		if args[i] == flag {
			out = append(out, args[i+1])
		}
	}
	return out
}

func (f *fakeRelease) gh(ctx context.Context, args ...string) ([]byte, error) {
	if !slices.Equal(flagValues(args, "--repo"), []string{repo}) {
		return nil, fmt.Errorf("unexpected --repo in %q", args)
	}
	switch args[1] {
	case "view":
		f.views++
		f.viewLimit = timeLeft(ctx)
		if f.onView != nil {
			f.onView()
		}
		if f.viewErr != nil {
			return nil, f.viewErr
		}
		// gh's own key names, and only the ones asked for.
		all := map[string]string{"tagName": f.tag, "publishedAt": f.publishedAt}
		out := map[string]string{}
		for _, k := range strings.Split(flagValues(args, "--json")[0], ",") {
			out[k] = all[k]
		}
		return json.Marshal(out)
	case "download":
		f.downloads++
		if args[2] != f.tag {
			return nil, fmt.Errorf("downloading %q, want %q", args[2], f.tag)
		}
		f.dlLimit = timeLeft(ctx)
		dir := flagValues(args, "--dir")[0]
		f.dlDir = dir
		// Only what was asked for, and not executable, as gh leaves it.
		for _, name := range flagValues(args, "--pattern") {
			if body, ok := f.assets[name]; ok {
				if err := os.WriteFile(filepath.Join(dir, name), body, 0o644); err != nil {
					return nil, err
				}
			}
		}
		if f.onDownload != nil {
			f.onDownload()
		}
		return nil, f.dlErr
	}
	return nil, fmt.Errorf("unexpected gh args %q", args)
}

func newUpdater(t *testing.T, f *fakeRelease, version string) *Updater {
	t.Helper()
	target := filepath.Join(t.TempDir(), "secretctl")
	if err := os.WriteFile(target, []byte("OLD"), 0o755); err != nil {
		t.Fatal(err)
	}
	return &Updater{
		Version: version,
		Target:  target,
		Stamp:   filepath.Join(t.TempDir(), "state", "last-check"),
		Gh:      f.gh,
	}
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
	u.touchStamp()
	at := time.Now().Add(-age)
	if err := os.Chtimes(u.Stamp, at, at); err != nil {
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
			if filepath.Dir(f.dlDir) != filepath.Dir(u.Target) {
				t.Errorf("downloaded to %s, not beside the target", f.dlDir)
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

// A hung gh must not hang the session, and a manual update on a slow link needs
// longer than the hook does.
func TestTimeLimits(t *testing.T) {
	manual, scheduled := goodRelease(), goodRelease()
	if _, err := newUpdater(t, manual, "v1.1.0").Update(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := newUpdater(t, scheduled, "v1.1.0").Scheduled(context.Background()); err != nil {
		t.Fatal(err)
	}
	if manual.viewLimit <= 0 || scheduled.viewLimit <= 0 || scheduled.dlLimit <= 0 {
		t.Errorf("unbounded gh call: view %s/%s, download %s",
			manual.viewLimit, scheduled.viewLimit, scheduled.dlLimit)
	}
	if manual.dlLimit <= scheduled.dlLimit {
		t.Errorf("manual download limit %s, want longer than scheduled %s", manual.dlLimit, scheduled.dlLimit)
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
	for path, want := range map[string]bool{stale: false, fresh: true, neighbour: true, f.dlDir: false} {
		if _, err := os.Stat(path); (err == nil) != want {
			t.Errorf("%s: exists = %v, want %v", filepath.Base(path), err == nil, want)
		}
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
		{"download fails halfway", func(f *fakeRelease) { f.dlErr = errGh }, errGh},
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

func TestBadTagIsNeverDownloaded(t *testing.T) {
	for _, tag := range []string{"", "v1.2", "1.2.0", "v1.2.0-rc1", "--clobber", "v1.2.0\n--clobber"} {
		t.Run(fmt.Sprintf("%q", tag), func(t *testing.T) {
			f := goodRelease()
			f.tag = tag
			u := newUpdater(t, f, "v1.1.0")

			if _, err := u.Update(context.Background()); !errors.Is(err, errBadTag) {
				t.Errorf("err = %v, want %v", err, errBadTag)
			}
			if f.downloads != 0 {
				t.Errorf("downloads = %d, want 0", f.downloads)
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
		f.viewErr = errGh
		u := newUpdater(t, f, "v1.1.0")

		if _, err := u.Scheduled(context.Background()); !errors.Is(err, errGh) {
			t.Fatalf("err = %v, want %v", err, errGh)
		}
		if line, err := u.Scheduled(context.Background()); line != "" || err != nil {
			t.Errorf("second run = %q, %v; want nothing", line, err)
		}
		if f.views != 1 {
			t.Errorf("lookups = %d, want 1", f.views)
		}
	})

	tests := []struct {
		name  string
		age   time.Duration
		views int
	}{
		{"within a day", 23 * time.Hour, 0},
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
	st, err := os.Stat(u.Stamp)
	if err != nil {
		t.Fatal(err)
	}
	if age := time.Since(st.ModTime()); age > time.Minute {
		t.Errorf("stamp is %s old, want it refreshed", age)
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

func TestRunGh(t *testing.T) {
	t.Run("disables prompts and reports what gh said", func(t *testing.T) {
		fakeGh(t, `echo "prompt=$GH_PROMPT_DISABLED run gh auth login" >&2; exit 4`)

		_, err := RunGh(context.Background(), "release", "view")
		want := "gh: exit status 4: prompt=1 run gh auth login"
		if err == nil || err.Error() != want {
			t.Errorf("err = %v, want %q", err, want)
		}
	})

	t.Run("missing gh", func(t *testing.T) {
		t.Setenv("PATH", t.TempDir())

		_, err := RunGh(context.Background(), "release", "view")
		if !errors.Is(err, exec.ErrNotFound) {
			t.Errorf("err = %v, want %v", err, exec.ErrNotFound)
		}
	})
}

func fakeGh(t *testing.T, body string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "gh")
	if err := os.WriteFile(path, script(body), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	return path
}

func TestChildFailureMessages(t *testing.T) {
	gh := func(ctx context.Context, _ string) error {
		_, err := RunGh(ctx, "release", "view")
		return err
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
	const hang = "exec /bin/sleep 5"

	tests := []struct {
		name, body string
		ctx        func() (context.Context, context.CancelFunc)
		run        func(context.Context, string) error
		want       string
		is         error
	}{
		{"gh timeout", hang, short, gh, "gh: timed out after 50ms: context deadline exceeded", context.DeadlineExceeded},
		{"gh cancelled", hang, cancelled, gh, "gh: context canceled", context.Canceled},
		{"gh silent failure", "exit 4", long, gh, "gh: exit status 4", nil},
		{"smoke timeout", hang, short, smoke,
			"smoke test failed: timed out after 50ms: context deadline exceeded", context.DeadlineExceeded},
		{"smoke stderr", "echo ' bad CPU type ' >&2; exit 1", long, smoke,
			"smoke test failed: exit status 1: bad CPU type", errSmoke},
		{"smoke silent failure", "exit 1", long, smoke, "smoke test failed: exit status 1", errSmoke},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := fakeGh(t, tt.body)
			ctx, cancel := tt.ctx()
			defer cancel()

			err := tt.run(ctx, path)
			if err == nil || err.Error() != tt.want {
				t.Fatalf("err = %v, want %q", err, tt.want)
			}
			if tt.is != nil && !errors.Is(err, tt.is) {
				t.Errorf("err = %v, want it to wrap %v", err, tt.is)
			}
		})
	}
}
