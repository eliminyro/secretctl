// Package selfupdate replaces the running binary with the latest release.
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
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
)

const (
	// APIBase and DownloadBase are what a real Updater is built with.
	APIBase      = "https://api.github.com"
	DownloadBase = "https://github.com"

	repo            = "eliminyro/secretctl"
	userAgent       = "secretctl"
	devVersion      = "dev"
	checkInterval   = 24 * time.Hour
	minReleaseAge   = 3 * time.Hour
	lookupTimeout   = 15 * time.Second
	downloadTimeout = 5 * time.Minute
	smokeTimeout    = 10 * time.Second
	checksumsAsset  = "checksums.txt"
	tmpPrefix       = ".secretctl-update-"
	staleTmpAge     = time.Hour
	maxMetadata     = 1 << 20
	maxAsset        = 64 << 20
	maxRedirects    = 10
)

var releaseTag = regexp.MustCompile(`^v\d+\.\d+\.\d+$`)

var (
	errBadTag      = errors.New("release tag is not vX.Y.Z")
	errPublishTime = errors.New("unreadable publish time")
	errTooYoung    = errors.New("release is too new")
	errNoChecksum  = errors.New("no checksum for this platform")
	errChecksum    = errors.New("checksum mismatch")
	errSmoke       = errors.New("smoke test failed")
	errStatus      = errors.New("unexpected status")
	errTooLarge    = errors.New("response is too large")
	errDowngrade   = errors.New("refusing a redirect from https to plain http")
	errRedirects   = errors.New("too many redirects")
)

// ResolveVersion prefers the link-time stamp, then a plain vX.Y.Z module version
// (`go install …@vX.Y.Z` or a clean tagged checkout), else "dev".
func ResolveVersion(stamped, module string) string {
	if stamped == devVersion && releaseTag.MatchString(module) {
		return module
	}
	return stamped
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

// ChildEnv is all a spawned secretctl gets: the rest of the environment may
// hold resolved secrets.
func ChildEnv() []string {
	env := []string{} // nil would inherit everything
	for _, name := range []string{
		"HOME", "XDG_CACHE_HOME", "PATH", "TMPDIR", "SSL_CERT_FILE", "SSL_CERT_DIR",
		"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY",
		"http_proxy", "https_proxy", "no_proxy", "all_proxy",
	} {
		if value, ok := os.LookupEnv(name); ok {
			env = append(env, name+"="+value)
		}
	}
	return env
}

// Updater replaces Target with the latest release.
type Updater struct {
	Version string                        // running version
	Target  string                        // binary to replace, symlinks resolved
	Stamp   string                        // last check: mtime is when, content the outcome
	Debugf  func(format string, a ...any) // optional

	APIBase, DownloadBase string
	transport             http.RoundTripper // nil is the default, which honours proxies
}

func (u *Updater) debugf(format string, a ...any) {
	if u.Debugf != nil {
		u.Debugf(format, a...)
	}
}

type release struct {
	TagName     string `json:"tag_name"`
	PublishedAt string `json:"published_at"`
}

// Update installs the latest release whenever its tag differs, ignoring the
// throttle, dev guard and release age. It returns the line to print.
func (u *Updater) Update(ctx context.Context) (string, error) {
	tag, err := u.update(ctx, 0)
	if err != nil {
		return "", err
	}
	u.record("ok")
	if u.Stamp != "" {
		u.writeStamp(startStamp(u.Stamp), "")
	}
	if tag == "" {
		return fmt.Sprintf("secretctl is already at %s.", u.Version), nil
	}
	return u.updatedLine(tag), nil
}

// Scheduled is the unattended check: release builds only, once a day, old
// enough releases only. The line is empty unless something was installed.
func (u *Updater) Scheduled(ctx context.Context) (string, error) {
	if !IsRelease(u.Version) {
		u.debugf("scheduled update: skipped, %s is not a release", u.Version)
		return "", nil
	}
	if last, ok := lastCheck(u.Stamp); ok {
		u.debugf("scheduled update: skipped, %s", last)
		return "", nil
	}
	// Stamped before the lookup, so a failing check is not retried on every run.
	u.record("unfinished")
	tag, err := u.update(ctx, minReleaseAge)
	if err != nil {
		u.record(strings.Join(strings.Fields(err.Error()), " "))
		return "", err
	}
	u.record("ok")
	if tag == "" {
		u.debugf("scheduled update: already at %s", u.Version)
		return "", nil
	}
	return u.updatedLine(tag), nil
}

func (u *Updater) updatedLine(tag string) string {
	return fmt.Sprintf("secretctl updated %s → %s.", u.Version, tag)
}

// record stores the outcome of a check. Without a cache directory there is no
// stamp path, and a relative one would land in the working directory.
func (u *Updater) record(outcome string) {
	if u.Stamp == "" {
		u.debugf("update stamp: no user cache directory")
		return
	}
	u.writeStamp(u.Stamp, outcome+"\n")
}

// writeStamp only reports failures with --debug: they just cost throttling.
func (u *Updater) writeStamp(path, content string) {
	if err := writeStamp(path, content); err != nil {
		u.debugf("update stamp: %v", err)
	}
}

// IsRelease reports whether version is a release tag.
func IsRelease(version string) bool { return releaseTag.MatchString(version) }

// StampPath is kept out of ~/.cache/secretctl, which holds the Vault token.
func StampPath() (string, error) {
	dir, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "secretctl-update", "last-check"), nil
}

// ClaimStart allows one background check per interval. It stamps its own file,
// so the child still sees a check as due; an unstorable stamp starts nothing.
func ClaimStart(stamp string) error {
	if last, ok := lastCheck(stamp); ok {
		return errors.New(last)
	}
	if age, ok := stampedWithin(startStamp(stamp)); ok {
		return fmt.Errorf("started %s ago", age)
	}
	return writeStamp(startStamp(stamp), "")
}

func startStamp(stamp string) string { return filepath.Join(filepath.Dir(stamp), "last-start") }

// lastCheck describes a check made within the interval.
func lastCheck(stamp string) (string, bool) {
	age, ok := stampedWithin(stamp)
	if !ok {
		return "", false
	}
	last := fmt.Sprintf("last check %s ago", age)
	if outcome, err := os.ReadFile(stamp); err == nil && len(outcome) > 0 {
		last += ": " + strings.TrimSpace(string(outcome))
	}
	return last, true
}

// stampedWithin reports a stamp within one interval of now. Slightly ahead is
// server clock skew; far ahead is a wrong clock that must not stop checks.
func stampedWithin(path string) (time.Duration, bool) {
	st, err := os.Stat(path)
	if err != nil {
		return 0, false
	}
	age := time.Since(st.ModTime())
	return age.Round(time.Second), age > -checkInterval && age < checkInterval
}

// writeStamp replaces path by rename, so a symlink there is never written through.
func writeStamp(path, content string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".stamp-*")
	if err != nil {
		return err
	}
	_, err = f.WriteString(content)
	err = errors.Join(err, f.Close())
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		_ = os.Remove(f.Name())
	}
	return err
}

// update returns the installed tag, or "" when already current. A zero minAge
// skips the age check.
func (u *Updater) update(ctx context.Context, minAge time.Duration) (string, error) {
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
	if err := u.install(ctx, rel.TagName); err != nil {
		return "", fmt.Errorf("installing %s: %w", rel.TagName, err)
	}
	return rel.TagName, nil
}

func (u *Updater) latest(ctx context.Context) (release, error) {
	ctx, cancel := withTimeout(ctx, lookupTimeout)
	defer cancel()
	var rel release
	var body bytes.Buffer
	if err := u.get(ctx, u.APIBase+"/repos/"+repo+"/releases/latest", "application/vnd.github+json",
		maxMetadata, &body); err != nil {
		return rel, err
	}
	if err := json.Unmarshal(body.Bytes(), &rel); err != nil {
		return rel, fmt.Errorf("parsing release: %w", err)
	}
	if !releaseTag.MatchString(rel.TagName) {
		return rel, fmt.Errorf("%w: %q", errBadTag, rel.TagName)
	}
	return rel, nil
}

// get writes the body of a 200 response to w. A body over limit is an error,
// never a truncation. Requests carry no credentials.
func (u *Updater) get(ctx context.Context, address, accept string, limit int64, w io.Writer) (err error) {
	defer func() {
		if err == nil {
			return
		}
		// Report the address asked for, not the signed one a redirect led to.
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			err = urlErr.Err
		}
		if ctx.Err() != nil {
			err = context.Cause(ctx)
		}
		err = fmt.Errorf("GET %s: %w", address, err)
	}()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", accept)
	client := &http.Client{Transport: u.transport, CheckRedirect: refuseDowngrade}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()

	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusForbidden, http.StatusTooManyRequests:
		return fmt.Errorf("%w %s, possibly GitHub's rate limit: try again later", errStatus, resp.Status)
	default:
		return fmt.Errorf("%w %s", errStatus, resp.Status)
	}
	n, err := io.Copy(w, io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return err
	}
	if n > limit {
		return fmt.Errorf("%w: over %d bytes", errTooLarge, limit)
	}
	return nil
}

func refuseDowngrade(req *http.Request, via []*http.Request) error {
	if via[0].URL.Scheme == "https" && req.URL.Scheme != "https" {
		return errDowngrade
	}
	if len(via) >= maxRedirects {
		return errRedirects
	}
	return nil
}

func (u *Updater) download(ctx context.Context, address, path string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	err = u.get(ctx, address, "application/octet-stream", maxAsset, f)
	return errors.Join(err, f.Close())
}

// install downloads, verifies, smoke-tests and renames into place. The temp
// dir sits beside the target so that the rename is atomic.
func (u *Updater) install(ctx context.Context, tag string) error {
	removeStale(filepath.Dir(u.Target))
	dir, err := os.MkdirTemp(filepath.Dir(u.Target), tmpPrefix+"*")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(dir) }()

	asset := fmt.Sprintf("secretctl_%s_%s", runtime.GOOS, runtime.GOARCH)
	dlCtx, cancel := withTimeout(ctx, downloadTimeout)
	defer cancel()
	// Built from the validated tag; no address is ever taken from the payload.
	from := u.DownloadBase + "/" + repo + "/releases/download/" + tag + "/"
	path := filepath.Join(dir, asset)
	if err := u.download(dlCtx, from+asset, path); err != nil {
		return err
	}
	var sums bytes.Buffer
	if err := u.get(dlCtx, from+checksumsAsset, "application/octet-stream", maxMetadata, &sums); err != nil {
		return err
	}
	want := checksumFor(sums.String(), asset)
	if want == "" {
		return fmt.Errorf("%w: %s", errNoChecksum, asset)
	}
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
	cmd.Env = ChildEnv()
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
