package cmd

import (
	"fmt"
	"io"
	"strings"

	"github.com/eliminyro/secretctl/internal/provider"
	"github.com/eliminyro/secretctl/internal/template"
)

// parseWriteRef parses a template ref without braces and returns the Writer
// for its provider. Only providers that implement provider.Writer qualify.
func parseWriteRef(cmdName, arg string) (template.Ref, provider.Writer, error) {
	refs := template.Parse("{{" + arg + "}}")
	if len(refs) != 1 || refs[0].Raw != "{{"+arg+"}}" {
		return template.Ref{}, nil, fmt.Errorf("%s: %q is not a valid reference (expected e.g. vault:mount@path:field)", cmdName, arg)
	}
	ref := refs[0]
	if ref.Type == template.RefVault && (ref.Mount == "" || ref.Path == "") {
		return ref, nil, fmt.Errorf("%s: %q needs a mount and a path (vault:mount@path)", cmdName, arg)
	}
	if ref.Type != template.RefVault && ref.Type != template.RefGCP {
		return ref, nil, fmt.Errorf("%s: provider %s does not support writes", cmdName, ref.Provider)
	}

	reg := testProviderRegistry
	if reg == nil {
		var err error
		reg, err = loadProviders()
		if err != nil {
			return ref, nil, fmt.Errorf("loading providers: %w", err)
		}
	}
	p, ok := reg.Get(ref.Provider)
	if !ok {
		return ref, nil, fmt.Errorf("%s provider not configured", ref.Provider)
	}
	w, ok := p.(provider.Writer)
	if !ok {
		return ref, nil, fmt.Errorf("%s: provider %s does not support writes", cmdName, ref.Provider)
	}
	return ref, w, nil
}

// refTarget maps a parsed ref onto the path fields shared by put and delete.
func refTarget(ref template.Ref) (path, field, project, version string) {
	if ref.Type == template.RefVault {
		return ref.Mount + "@" + ref.Path, ref.Field, "", ""
	}
	return ref.Secret, "", ref.Project, ref.Version
}

func printResult(w io.Writer, verb, ref string, res *provider.WriteResult) {
	var b strings.Builder
	if res.DryRun {
		b.WriteString("dry-run: would ")
	}
	fmt.Fprintf(&b, "%s %s: %s", verb, ref, res.Action)
	if res.Version != "" {
		fmt.Fprintf(&b, " version=%s", res.Version)
	}
	if res.Detail != "" {
		fmt.Fprintf(&b, " %s", res.Detail)
	}
	_, _ = fmt.Fprintln(w, b.String())
}
