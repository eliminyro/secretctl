package generic

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"

	"github.com/eliminyro/secretctl/internal/provider"
)

// Provider implements provider.Provider as a passthrough to a user-supplied shell command.
type Provider struct {
	fetchCmd string
}

// New creates a Generic provider.
// fetchCmd is a shell command template that receives SECRETCTL_PATH and SECRETCTL_FIELD
// as environment variables.
func New(fetchCmd string) *Provider {
	return &Provider{
		fetchCmd: fetchCmd,
	}
}

func (p *Provider) Name() string { return "generic" }

func (p *Provider) Validate(_ context.Context) error {
	if p.fetchCmd == "" {
		return fmt.Errorf("generic: fetchCmd is empty")
	}
	return nil
}

func (p *Provider) Fetch(ctx context.Context, req provider.FetchRequest) (*provider.Secret, error) {
	path := req.Path
	field := req.Field
	if p.fetchCmd == "" {
		return nil, fmt.Errorf("generic: fetchCmd is empty")
	}

	cmd := exec.CommandContext(ctx, "sh", "-c", p.fetchCmd) //nolint:gosec // intentional user-provided command
	cmd.Env = append(cmd.Environ(),
		"SECRETCTL_PATH="+path,
		"SECRETCTL_FIELD="+field,
	)

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("generic: command failed: %w: %s", err, stderr.String())
	}

	name := path
	if field != "" {
		name = fmt.Sprintf("%s:%s", path, field)
	}

	return &provider.Secret{
		Name:  name,
		Value: strings.TrimRight(stdout.String(), "\n"),
	}, nil
}

func (p *Provider) List(_ context.Context, _ string) ([]provider.ListEntry, error) {
	return nil, fmt.Errorf("generic: List not implemented")
}

func (p *Provider) Rotate(_ context.Context, _ string) (*provider.Secret, error) {
	return nil, fmt.Errorf("generic: Rotate not implemented")
}

func (p *Provider) Revoke(_ context.Context, _ string) error {
	return fmt.Errorf("generic: Revoke not implemented")
}

func (p *Provider) CacheKey(req provider.FetchRequest) string {
	return req.Path + ":" + req.Field
}
