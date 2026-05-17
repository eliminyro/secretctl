package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/eliminyro/secretctl/internal/provider"
	"github.com/eliminyro/secretctl/internal/store"
	"github.com/spf13/cobra"
)

var putCmd = &cobra.Command{
	Use:   "put <name>",
	Short: "Write a secret to its provider (full overwrite)",
	Long: `Writes a secret value to the upstream provider, fully replacing any
existing payload. Use --field for KV-shaped backends (Vault, K8s),
--value for opaque-blob backends (GitHub, GitLab CI value, GCP, AWS).
The two are mutually exclusive.

For new secret names, --provider and --path are required. Existing
names inherit their binding from the local store.`,
	Args:          cobra.ExactArgs(1),
	RunE:          runPut,
	SilenceErrors: true,
	SilenceUsage:  true,
}

var (
	putField     []string
	putValue     string
	putFromFile  string
	putFromJSON  string
	putProvider  string
	putPath      string
	putProject   string
	putRegion    string
	putNamespace string
)

func init() {
	putCmd.Flags().StringArrayVarP(&putField, "field", "f", nil, "field=value (repeatable; KV-shaped backends)")
	putCmd.Flags().StringVarP(&putValue, "value", "V", "", "single opaque value (mutex with --field)")
	putCmd.Flags().StringVar(&putFromFile, "from-file", "", "read --value content from file")
	putCmd.Flags().StringVar(&putFromJSON, "from-json", "", "read --field payload from JSON file or '-' for stdin (not implemented, Phase 1)")
	putCmd.Flags().StringVar(&putProvider, "provider", "", "provider name (required for new secrets)")
	putCmd.Flags().StringVar(&putPath, "path", "", "provider-specific path (required for new secrets)")
	putCmd.Flags().StringVarP(&putProject, "project", "P", "", "GCP project ID")
	putCmd.Flags().StringVarP(&putRegion, "region", "r", "", "AWS region")
	putCmd.Flags().StringVarP(&putNamespace, "namespace", "n", "", "Kubernetes namespace")
	rootCmd.AddCommand(putCmd)
}

func runPut(cmd *cobra.Command, args []string) error {
	name := args[0]
	ctx := context.Background()

	bind, err := resolveWriter(ctx, name, putProvider, putPath)
	if err != nil {
		_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "put %q: %v\n", name, err)
		return err
	}

	req, err := buildPutRequest(bind.Path)
	if err != nil {
		return fmt.Errorf("put %q: %w", name, err)
	}

	sec, err := bind.Writer.Put(ctx, req)
	if err != nil {
		return fmt.Errorf("put %q: %w", name, err)
	}

	if mirrorErr := mirrorPut(ctx, name, bind, &req, sec); mirrorErr != nil {
		_, _ = fmt.Fprintf(cmd.ErrOrStderr(),
			"warning: %s: local mirror failed; next read will refetch (%v)\n", name, mirrorErr)
	}

	if sec != nil && sec.Version != "" {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s: put ok (version %s)\n", name, sec.Version)
	} else {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s: put ok\n", name)
	}
	return nil
}

// mirrorPut upserts the local store after a successful upstream put. The
// stored Value is whatever the provider returned in sec.Value if set;
// otherwise, the request payload is serialized as JSON (KV) or kept as bytes (blob).
func mirrorPut(ctx context.Context, name string, bind *writerBinding, req *provider.PutRequest, sec *provider.Secret) error {
	st, err := loadStoreForCmd()
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()

	var value []byte
	if sec != nil && sec.Value != "" {
		value = []byte(sec.Value)
	} else if len(req.Payload) > 0 {
		b, jerr := json.Marshal(req.Payload)
		if jerr != nil {
			return fmt.Errorf("serializing payload for mirror: %w", jerr)
		}
		value = b
	} else {
		value = req.Value
	}

	version := 0
	if sec != nil && sec.Version != "" {
		if n, perr := strconv.Atoi(sec.Version); perr == nil {
			version = n
		}
	}

	rec := &store.SecretRecord{
		Name:      name,
		Provider:  bind.Provider,
		Path:      bind.Path,
		Value:     value,
		Version:   version,
		UpdatedAt: time.Now(),
	}
	_, err = st.Put(ctx, rec, 0) // expectedVersion=0 → no optimistic locking
	return err
}

func buildPutRequest(path string) (provider.PutRequest, error) {
	// Blob inputs populate req.Value; KV inputs populate req.Payload. They are
	// mutually exclusive — a secret is either an opaque blob or a KV map.
	hasBlob := putValue != "" || putFromFile != ""
	hasKV := len(putField) > 0 || putFromJSON != ""
	if hasBlob && hasKV {
		return provider.PutRequest{}, fmt.Errorf("blob inputs (--value/--from-file) are mutually exclusive with KV inputs (--field/--from-json)")
	}
	if putValue != "" && putFromFile != "" {
		return provider.PutRequest{}, fmt.Errorf("--value and --from-file are mutually exclusive")
	}
	if !hasBlob && !hasKV {
		return provider.PutRequest{}, fmt.Errorf("no payload: provide --value, --field, --from-file, or --from-json")
	}

	req := provider.PutRequest{
		Path:      path,
		Project:   putProject,
		Region:    putRegion,
		Namespace: putNamespace,
	}

	switch {
	case putFromFile != "":
		data, err := os.ReadFile(putFromFile)
		if err != nil {
			return provider.PutRequest{}, fmt.Errorf("reading --from-file: %w", err)
		}
		req.Value = data
	case putValue != "":
		req.Value = []byte(putValue)
	}

	if len(putField) > 0 {
		req.Payload = make(map[string]string, len(putField))
		for _, kv := range putField {
			k, v, ok := strings.Cut(kv, "=")
			if !ok {
				return provider.PutRequest{}, fmt.Errorf("invalid --field %q: expected key=value", kv)
			}
			req.Payload[k] = v
		}
	}

	if putFromJSON != "" {
		return provider.PutRequest{}, fmt.Errorf("--from-json not implemented yet (planned for Phase 1)")
	}

	return req, nil
}
