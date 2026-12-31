package template

import (
	"fmt"
	"regexp"
	"strings"
)

// RefType identifies the template provider type.
type RefType string

const (
	RefSecret RefType = "secret"
	RefVault  RefType = "vault"
	RefGCP    RefType = "gcp"
)

// Ref is a parsed template reference.
type Ref struct {
	Raw      string // original match including {{ }}
	Type     RefType
	Provider string // "secret", "vault", "gcp"

	// For secret: refs
	Name string // secret name in the store

	// For vault: refs
	Mount string
	Path  string
	Field string

	// For gcp: refs
	Project string
	Secret  string
	Version string
}

var templateRe = regexp.MustCompile(`\{\{(secret|vault|gcp):([^}]*)\}\}`)

// Parse extracts all template references from a string.
func Parse(input string) []Ref {
	matches := templateRe.FindAllStringSubmatchIndex(input, -1)
	if matches == nil {
		return nil
	}

	refs := make([]Ref, 0, len(matches))
	for _, m := range matches {
		raw := input[m[0]:m[1]]
		typ := input[m[2]:m[3]]
		body := input[m[4]:m[5]]

		ref := Ref{
			Raw:      raw,
			Type:     RefType(typ),
			Provider: typ,
		}

		switch ref.Type {
		case RefSecret:
			ref.Name = body
		case RefVault:
			parseVault(&ref, body)
		case RefGCP:
			parseGCP(&ref, body)
		}

		refs = append(refs, ref)
	}

	return refs
}

func parseVault(ref *Ref, body string) {
	// Format: mount@path:field or mount@path or mount or empty
	if body == "" {
		return
	}

	atIdx := strings.Index(body, "@")
	if atIdx < 0 {
		// Just mount name
		ref.Mount = body
		return
	}

	ref.Mount = body[:atIdx]
	rest := body[atIdx+1:]

	colonIdx := strings.LastIndex(rest, ":")
	if colonIdx < 0 {
		ref.Path = rest
		return
	}

	ref.Path = rest[:colonIdx]
	ref.Field = rest[colonIdx+1:]
}

func parseGCP(ref *Ref, body string) {
	// Format: project/secret:version or project/secret or project
	if body == "" {
		return
	}

	slashIdx := strings.Index(body, "/")
	if slashIdx < 0 {
		ref.Project = body
		return
	}

	ref.Project = body[:slashIdx]
	rest := body[slashIdx+1:]

	colonIdx := strings.LastIndex(rest, ":")
	if colonIdx < 0 {
		ref.Secret = rest
		return
	}

	ref.Secret = rest[:colonIdx]
	ref.Version = rest[colonIdx+1:]
}

// Resolve replaces all template references in input using the resolver function.
// Replaced text is never scanned again.
func Resolve(input string, resolver func(ref Ref) (string, error)) (string, error) {
	locs := templateRe.FindAllStringIndex(input, -1)

	var result strings.Builder
	last := 0
	for i, ref := range Parse(input) {
		val, err := resolver(ref)
		if err != nil {
			return "", fmt.Errorf("resolving %s: %w", ref.Raw, err)
		}
		result.WriteString(input[last:locs[i][0]])
		result.WriteString(val)
		last = locs[i][1]
	}
	result.WriteString(input[last:])

	return result.String(), nil
}
