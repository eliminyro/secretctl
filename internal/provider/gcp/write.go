package gcp

import (
	"context"
	"crypto/subtle"
	"fmt"
	"strconv"
	"strings"

	"cloud.google.com/go/secretmanager/apiv1/secretmanagerpb"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/eliminyro/secretctl/internal/provider"
)

var _ provider.Writer = (*Provider)(nil)

// scrub reduces a backend error to its status code; messages may echo input.
func scrub(op string, err error) error {
	return fmt.Errorf("gcp: %s: %s", op, status.Code(err))
}

func (p *Provider) missingErr(name, version string, err error) error {
	if status.Code(err) == codes.NotFound {
		if version != "" {
			return fmt.Errorf("gcp: %s version %s not found", name, version)
		}
		return fmt.Errorf("gcp: %s not found", name)
	}
	return scrub("checking "+name, err)
}

func (p *Provider) projectFor(project string) (string, error) {
	if project == "" {
		project = p.projectID
	}
	if project == "" {
		return "", fmt.Errorf("gcp: no project specified (set in config or use project/secret path)")
	}
	return project, nil
}

func (p *Provider) Put(ctx context.Context, req provider.PutRequest) (*provider.WriteResult, error) {
	project, err := p.projectFor(req.Project)
	if err != nil {
		return nil, err
	}
	name := req.Path
	if name == "" {
		return nil, fmt.Errorf("gcp: empty secret name")
	}
	if req.Field != "" {
		return nil, fmt.Errorf("gcp: put does not support fields; the whole secret value is written")
	}
	if req.Value == nil || len(req.Value.Bytes()) == 0 {
		return nil, fmt.Errorf("gcp: refusing to write an empty value")
	}
	parent := fmt.Sprintf("projects/%s/secrets/%s", project, name)

	// NotFound: the secret is missing or has no versions. A disabled or
	// destroyed latest version means the secret exists and holds no live value.
	latest, err := p.client.GetSecretVersion(ctx, &secretmanagerpb.GetSecretVersionRequest{Name: parent + "/versions/latest"})
	missing := err != nil && status.Code(err) == codes.NotFound
	if err != nil && !missing {
		return nil, scrub("checking "+name, err)
	}
	enabledLatest := err == nil && latest.GetState() == secretmanagerpb.SecretVersion_ENABLED
	if enabledLatest && !req.Overwrite {
		return nil, fmt.Errorf("gcp: %s already has a value; use --overwrite to add a new version", name)
	}
	if missing && !req.Create {
		return nil, fmt.Errorf("gcp: %s does not exist or has no versions; use --create to create it", name)
	}
	action := "add-version"
	if missing {
		action = "create"
	}
	if req.DryRun {
		return &provider.WriteResult{Action: action, DryRun: true}, nil
	}

	created := false
	if missing {
		_, err := p.client.CreateSecret(ctx, &secretmanagerpb.CreateSecretRequest{
			Parent:   "projects/" + project,
			SecretId: name,
			Secret: &secretmanagerpb.Secret{Replication: &secretmanagerpb.Replication{
				Replication: &secretmanagerpb.Replication_Automatic_{Automatic: &secretmanagerpb.Replication_Automatic{}},
			}},
		})
		if err != nil && status.Code(err) != codes.AlreadyExists {
			return nil, scrub("creating "+name, err)
		}
		created = err == nil
	}

	sv, err := p.client.AddSecretVersion(ctx, &secretmanagerpb.AddSecretVersionRequest{
		Parent:  parent,
		Payload: &secretmanagerpb.SecretPayload{Data: req.Value.Bytes()},
	})
	if err != nil {
		if created {
			return nil, fmt.Errorf("gcp: secret %s was created empty but adding the version failed (%s); rerun with --create to add it",
				name, status.Code(err))
		}
		return nil, scrub("writing "+name, err)
	}
	version := sv.GetName()[strings.LastIndex(sv.GetName(), "/")+1:]

	back, err := p.client.AccessSecretVersion(ctx, &secretmanagerpb.AccessSecretVersionRequest{Name: sv.GetName()})
	if err != nil {
		return nil, fmt.Errorf("gcp: version %s of %s was written but read-back failed: %s", version, name, status.Code(err))
	}
	if subtle.ConstantTimeCompare(back.GetPayload().GetData(), req.Value.Bytes()) != 1 {
		return nil, fmt.Errorf("gcp: version %s of %s was written but read-back does not match the written value", version, name)
	}
	return &provider.WriteResult{Action: action, Version: version}, nil
}

func (p *Provider) Delete(ctx context.Context, req provider.DeleteRequest) (*provider.WriteResult, error) {
	project, err := p.projectFor(req.Project)
	if err != nil {
		return nil, err
	}
	name := req.Path
	if name == "" {
		return nil, fmt.Errorf("gcp: empty secret name")
	}
	if req.Field != "" {
		return nil, fmt.Errorf("gcp: delete does not support fields")
	}
	secretName := fmt.Sprintf("projects/%s/secrets/%s", project, name)

	if req.Version == "" {
		if req.Destroy {
			return nil, fmt.Errorf("gcp: --destroy needs a version (gcp:project/secret:version)")
		}
		if !req.Force {
			return nil, fmt.Errorf("gcp: deleting the whole secret %s needs --force", name)
		}
		if req.DryRun {
			if _, err := p.client.GetSecret(ctx, &secretmanagerpb.GetSecretRequest{Name: secretName}); err != nil {
				return nil, p.missingErr(name, "", err)
			}
			return &provider.WriteResult{Action: "delete-secret", DryRun: true}, nil
		}
		if err := p.client.DeleteSecret(ctx, &secretmanagerpb.DeleteSecretRequest{Name: secretName}); err != nil {
			return nil, scrub("deleting "+name, err)
		}
		return &provider.WriteResult{Action: "delete-secret"}, nil
	}

	if _, err := strconv.ParseUint(req.Version, 10, 64); err != nil {
		return nil, fmt.Errorf("gcp: version %q must be a number", req.Version)
	}
	versionName := secretName + "/versions/" + req.Version
	checkVersion := func() error {
		if _, err := p.client.GetSecretVersion(ctx, &secretmanagerpb.GetSecretVersionRequest{Name: versionName}); err != nil {
			return p.missingErr(name, req.Version, err)
		}
		return nil
	}
	if req.Destroy {
		if !req.Force {
			return nil, fmt.Errorf("gcp: destroying %s version %s is irreversible and needs --force", name, req.Version)
		}
		if req.DryRun {
			if err := checkVersion(); err != nil {
				return nil, err
			}
			return &provider.WriteResult{Action: "destroy-version", Version: req.Version, DryRun: true}, nil
		}
		if _, err := p.client.DestroySecretVersion(ctx, &secretmanagerpb.DestroySecretVersionRequest{Name: versionName}); err != nil {
			return nil, scrub("destroying "+name, err)
		}
		return &provider.WriteResult{Action: "destroy-version", Version: req.Version}, nil
	}
	if req.DryRun {
		if err := checkVersion(); err != nil {
			return nil, err
		}
		return &provider.WriteResult{Action: "disable-version", Version: req.Version, DryRun: true}, nil
	}
	if _, err := p.client.DisableSecretVersion(ctx, &secretmanagerpb.DisableSecretVersionRequest{Name: versionName}); err != nil {
		return nil, scrub("disabling "+name, err)
	}
	return &provider.WriteResult{Action: "disable-version", Version: req.Version}, nil
}
