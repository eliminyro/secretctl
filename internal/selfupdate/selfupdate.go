// Package selfupdate replaces the running binary with the latest release.
package selfupdate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
)

const (
	// Host-qualified, so GH_HOST cannot redirect it.
	repo                     = "github.com/eliminyro/secretctl"
	devVersion               = "dev"
	checkInterval            = 24 * time.Hour
	minReleaseAge            = 3 * time.Hour
	lookupTimeout            = 15 * time.Second
	manualDownloadTimeout    = 5 * time.Minute
	scheduledDownloadTimeout = 60 * time.Second
	smokeTimeout             = 10 * time.Second
	checksumsAsset           = "checksums.txt"
	tmpPrefix                = ".secretctl-update-"
	staleTmpAge              = time.Hour
)

var releaseTag = regexp.MustCompile(`^v\d+\.\d+\.\d+$`)

var (
	errBadTag      = errors.New("release tag is not vX.Y.Z")
	errPublishTime = errors.New("unreadable publish time")
	errTooYoung    = errors.New("release is too new")
	errNoChecksum  = errors.New("no checksum for this platform")
	errChecksum    = errors.New("checksum mismatch")
	errSmoke       = errors.New("smoke test failed")
)

// ResolveVersion prefers the link-time stamp, then a plain vX.Y.Z module version
// (`go install …@vX.Y.Z` or a clean tagged checkout), else "dev".
func ResolveVersion(stamped, module string) string {
	if stamped == devVersion && releaseTag.MatchString(module) {
		return module
	}
	return stamped
}

// Gh runs the gh CLI and returns its stdout.
type Gh func(ctx context.Context, args ...string) ([]byte, error)

// RunGh is the real Gh. The repo is private and gh holds the login, so no
// token ever passes through secretctl.
func RunGh(ctx context.Context, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "gh", args...)
	cmd.Env = append(os.Environ(), "GH_PROMPT_DISABLED=1")
	cmd.WaitDelay = time.Second
	out, err := cmd.Output()
	switch {
	case errors.Is(err, exec.ErrNotFound):
		return nil, fmt.Errorf("the gh CLI is required, install it and run `gh auth login`: %w", err)
	case err != nil:
		return nil, fmt.Errorf("gh: %w", childError(ctx, err))
	}
	return out, nil
}

// withTimeout names the limit in the cause; a killed child only says "killed".
func withTimeout(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeoutCause(ctx, d, fmt.Errorf("timed out after %s: %w", d, context.DeadlineExceeded))
}

// childError explains a failed child: why ctx ended, else what it wrote to stderr.
func childError(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		if msg := strings.TrimSpace(string(exit.Stderr)); msg != "" {
			return fmt.Errorf("%w: %s", err, msg)
		}
	}
	return err
}

// Updater replaces Target with the latest release.
type Updater struct {
	Version string // running version
	Target  string // binary to replace, symlinks resolved
	Stamp   string // throttle file; its mtime is the last check
	Gh      Gh
	Debugf  func(format string, a ...any) // optional
}

func (u *Updater) debugf(format string, a ...any) {
	if u.Debugf != nil {
		u.Debugf(format, a...)
	}
}

type release struct {
	TagName     string `json:"tagName"`
	PublishedAt string `json:"publishedAt"`
}

// Update installs the latest release whenever its tag differs, ignoring the
// throttle, dev guard and release age. It returns the line to print.
func (u *Updater) Update(ctx context.Context) (string, error) {
	tag, err := u.update(ctx, 0, manualDownloadTimeout)
	if err != nil {
		return "", err
	}
	u.touchStamp()
	if tag == "" {
		return fmt.Sprintf("secretctl is already at %s.", u.Version), nil
	}
	return u.updatedLine(tag), nil
}

// Scheduled is the unattended check: release builds only, once a day, old
// enough releases only. The line is empty unless something was installed.
func (u *Updater) Scheduled(ctx context.Context) (string, error) {
	if u.Version == devVersion {
		u.debugf("scheduled update: skipped, this is a dev build")
		return "", nil
	}
	if st, err := os.Stat(u.Stamp); err == nil && time.Since(st.ModTime()) < checkInterval {
		u.debugf("scheduled update: skipped, last check %s ago", time.Since(st.ModTime()).Round(time.Second))
		return "", nil
	}
	// Stamped before the lookup, so a failing check is not retried every session.
	u.touchStamp()
	tag, err := u.update(ctx, minReleaseAge, scheduledDownloadTimeout)
	if err != nil {
		return "", err
	}
	if tag == "" {
		u.debugf("scheduled update: already at %s", u.Version)
		return "", nil
	}
	return u.updatedLine(tag), nil
}

func (u *Updater) updatedLine(tag string) string {
	return fmt.Sprintf("secretctl updated %s → %s.", u.Version, tag)
}

// touchStamp only reports failures with --debug: they just cost throttling.
func (u *Updater) touchStamp() {
	if u.Stamp == "" {
		u.debugf("update stamp: no user cache directory")
		return
	}
	err := os.MkdirAll(filepath.Dir(u.Stamp), 0o700)
	if err == nil {
		err = os.WriteFile(u.Stamp, nil, 0o600)
	}
	if err != nil {
		u.debugf("update stamp: %v", err)
	}
}

// update returns the installed tag, or "" when already current. A zero minAge
// skips the age check.
func (u *Updater) update(ctx context.Context, minAge, downloadLimit time.Duration) (string, error) {
	rel, err := u.latest(ctx)
	if err != nil {
		return "", fmt.Errorf("looking up the latest release of %s: %w", repo, err)
	}
	if rel.TagName == u.Version {
		return "", nil
	}
	if minAge > 0 {
		published, err := time.Parse(time.RFC3339, rel.PublishedAt)
		if err != nil {
			return "", fmt.Errorf("release %s: %w: %q", rel.TagName, errPublishTime, rel.PublishedAt)
		}
		if age := time.Since(published); age < minAge {
			return "", fmt.Errorf("release %s: %w: published %s ago", rel.TagName, errTooYoung, age.Round(time.Second))
		}
	}
	if err := u.install(ctx, rel.TagName, downloadLimit); err != nil {
		return "", fmt.Errorf("installing %s: %w", rel.TagName, err)
	}
	return rel.TagName, nil
}

func (u *Updater) latest(ctx context.Context) (release, error) {
	ctx, cancel := withTimeout(ctx, lookupTimeout)
	defer cancel()
	var rel release
	out, err := u.Gh(ctx, "release", "view", "--repo", repo, "--json", "tagName,publishedAt")
	if err != nil {
		return rel, err
	}
	if err := json.Unmarshal(out, &rel); err != nil {
		return rel, fmt.Errorf("parsing release: %w", err)
	}
	if !releaseTag.MatchString(rel.TagName) {
		return rel, fmt.Errorf("%w: %q", errBadTag, rel.TagName)
	}
	return rel, nil
}

// install downloads, verifies, smoke-tests and renames into place. The temp
// dir sits beside the target so that the rename is atomic.
func (u *Updater) install(ctx context.Context, tag string, downloadLimit time.Duration) error {
	removeStale(filepath.Dir(u.Target))
	dir, err := os.MkdirTemp(filepath.Dir(u.Target), tmpPrefix+"*")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(dir) }()

	asset := fmt.Sprintf("secretctl_%s_%s", runtime.GOOS, runtime.GOARCH)
	dlCtx, cancel := withTimeout(ctx, downloadLimit)
	defer cancel()
	if _, err := u.Gh(dlCtx, "release", "download", tag, "--repo", repo,
		"--pattern", asset, "--pattern", checksumsAsset, "--dir", dir); err != nil {
		return fmt.Errorf("downloading %s: %w", asset, err)
	}

	sums, err := os.ReadFile(filepath.Join(dir, checksumsAsset))
	if err != nil {
		return err
	}
	want := checksumFor(string(sums), asset)
	if want == "" {
		return fmt.Errorf("%w: %s", errNoChecksum, asset)
	}
	path := filepath.Join(dir, asset)
	got, err := hashFile(path)
	if err != nil {
		return err
	}
	if got != want {
		return fmt.Errorf("%w for %s: got %s, want %s", errChecksum, asset, got, want)
	}
	if err := os.Chmod(path, 0o755); err != nil {
		return err
	}
	if err := smokeTest(ctx, path, tag); err != nil {
		return err
	}
	return os.Rename(path, u.Target)
}

// removeStale clears temp dirs left beside the target by a killed run. The age
// limit spares a concurrent update.
func removeStale(parent string) {
	entries, err := os.ReadDir(parent)
	if err != nil {
		return
	}
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), tmpPrefix) {
			continue
		}
		if info, err := e.Info(); err == nil && time.Since(info.ModTime()) > staleTmpAge {
			_ = os.RemoveAll(filepath.Join(parent, e.Name()))
		}
	}
}

// smokeTest runs the download, so a wrong-arch, truncated or mis-tagged binary
// never replaces a working one.
func smokeTest(ctx context.Context, path, tag string) error {
	ctx, cancel := withTimeout(ctx, smokeTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "version")
	cmd.WaitDelay = time.Second
	out, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("%w: %w", errSmoke, childError(ctx, err))
	}
	if got, want := strings.TrimSpace(string(out)), "secretctl "+tag; got != want {
		return fmt.Errorf("%w: reported %q, want %q", errSmoke, got, want)
	}
	return nil
}

func hashFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// checksumFor pulls one asset's hash out of sha256sum output.
func checksumFor(sums, name string) string {
	for _, line := range strings.Split(sums, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && strings.TrimPrefix(fields[1], "*") == name {
			return strings.ToLower(fields[0])
		}
	}
	return ""
}
