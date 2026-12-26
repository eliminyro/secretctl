package cmd

import (
	"bytes"
	"fmt"
	"io"
	"strings"

	"github.com/eliminyro/secretctl/internal/generate"
	"github.com/eliminyro/secretctl/internal/memguard"
	"github.com/eliminyro/secretctl/internal/provider"
	"github.com/eliminyro/secretctl/internal/template"
	"github.com/spf13/cobra"
)

var putCmd = &cobra.Command{
	Use:   "put <ref>",
	Short: "Write a value to a provider (vault, gcp)",
	Long: `Writes one value using the reference syntax of exec templates, without braces.
The value is never printed and never taken from the command line. Choose
exactly one source:

  --generate [--length N] [--charset alnum|hex|base64url]   N is 1-4096, default 32
  --from '<ref>'   copy the value of another ref
  --stdin          read the value from stdin (up to 64 KiB; one trailing \n or \r\n is trimmed)

Examples:
  secretctl put vault:mount@path:field --generate --length 40
  secretctl put gcp:project/secret --from vault:mount@path:field --create
  printf %s "$V" | secretctl put vault:mount@path:field --stdin --overwrite

An existing value is only replaced with --overwrite. --dry-run writes nothing.

vault: the field is added to the secret, other fields are kept, and the write
uses check-and-set. Putting onto a soft-deleted latest version writes a version
with only the new field; older versions stay restorable.
gcp: a missing or empty secret needs --create. A secret whose latest version is
disabled or destroyed accepts a put without --overwrite. The overwrite check is
not atomic: GCP has no compare-and-swap.`,
	Args:         cobra.ExactArgs(1),
	RunE:         runPut,
	SilenceUsage: true,
}

type putOptions struct {
	generate  bool
	length    int
	charset   string
	from      string
	stdin     bool
	overwrite bool
	create    bool
	dryRun    bool
}

var putOpts = putOptions{length: 32, charset: "alnum"}

// maxStdinValue is the Secret Manager payload limit.
const maxStdinValue = 64 * 1024

func init() {
	f := putCmd.Flags()
	f.BoolVar(&putOpts.generate, "generate", false, "generate a random value")
	f.IntVar(&putOpts.length, "length", 32, "length of a generated value")
	f.StringVar(&putOpts.charset, "charset", "alnum", "charset of a generated value (alnum|hex|base64url)")
	f.StringVar(&putOpts.from, "from", "", "copy the value from another ref")
	f.BoolVar(&putOpts.stdin, "stdin", false, "read the value from stdin")
	f.BoolVar(&putOpts.overwrite, "overwrite", false, "replace an existing value")
	f.BoolVar(&putOpts.create, "create", false, "gcp: create the secret if it does not exist")
	f.BoolVar(&putOpts.dryRun, "dry-run", false, "report what would happen, write nothing")
	rootCmd.AddCommand(putCmd)
}

func runPut(cmd *cobra.Command, args []string) error {
	o := putOpts
	sources := 0
	for _, set := range []bool{o.generate, o.from != "", o.stdin} {
		if set {
			sources++
		}
	}
	if sources != 1 {
		return fmt.Errorf("put: choose exactly one of --generate, --from, --stdin")
	}

	ref, w, err := parseWriteRef("put", args[0])
	if err != nil {
		return err
	}
	path, field, project, version := refTarget(ref)
	if ref.Type == template.RefVault && field == "" {
		return fmt.Errorf("put: a vault ref needs a field (vault:mount@path:field)")
	}
	if ref.Type == template.RefVault && o.create {
		return fmt.Errorf("put: --create applies to gcp refs only")
	}
	if ref.Type == template.RefGCP && version != "" {
		return fmt.Errorf("put: a gcp ref must not name a version; put adds a new one")
	}

	value, err := putValue(cmd, o)
	if err != nil {
		return err
	}
	defer value.Destroy()

	res, err := w.Put(cmd.Context(), provider.PutRequest{
		Path: path, Field: field, Project: project,
		Value: value, Overwrite: o.overwrite, Create: o.create, DryRun: o.dryRun,
	})
	if err != nil {
		return err
	}
	printResult(cmd.OutOrStdout(), "put", args[0], res)
	return nil
}

// putValue obtains the value from the one chosen source, into protected memory.
func putValue(cmd *cobra.Command, o putOptions) (*memguard.SecureBytes, error) {
	switch {
	case o.generate:
		raw, err := generate.Value(o.length, o.charset)
		if err != nil {
			return nil, fmt.Errorf("put: %w", err)
		}
		defer wipe(raw)
		return memguard.New(raw), nil

	case o.from != "":
		src := o.from
		if !strings.HasPrefix(src, "{{") {
			src = "{{" + src + "}}"
		}
		refs := template.Parse(src)
		if len(refs) != 1 || refs[0].Raw != src {
			return nil, fmt.Errorf("put: --from %q is not a valid reference", o.from)
		}
		reg := testProviderRegistry
		if reg == nil {
			var err error
			if reg, err = loadProviders(); err != nil {
				return nil, fmt.Errorf("loading providers: %w", err)
			}
		}
		v, err := resolveRef(cmd.Context(), reg, refs[0])
		if err != nil {
			return nil, fmt.Errorf("put: reading --from source: %w", err)
		}
		if v == "" {
			return nil, fmt.Errorf("put: --from source is empty")
		}
		return memguard.NewFromString(v), nil

	default:
		raw, err := io.ReadAll(io.LimitReader(cmd.InOrStdin(), maxStdinValue+1))
		if err != nil {
			return nil, fmt.Errorf("put: reading stdin: %w", err)
		}
		defer wipe(raw)
		if len(raw) > maxStdinValue {
			return nil, fmt.Errorf("put: stdin value exceeds %d bytes", maxStdinValue)
		}
		if bytes.HasSuffix(raw, []byte("\n")) {
			raw = bytes.TrimSuffix(raw, []byte("\n"))
			raw = bytes.TrimSuffix(raw, []byte("\r"))
		}
		if len(raw) == 0 {
			return nil, fmt.Errorf("put: stdin value is empty")
		}
		return memguard.New(raw), nil
	}
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
