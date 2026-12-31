package template

import (
	"fmt"
	"testing"
)

func TestParseSecret(t *testing.T) {
	refs := Parse("use {{secret:db_password}} here")
	if len(refs) != 1 {
		t.Fatalf("expected 1 ref, got %d", len(refs))
	}

	r := refs[0]
	if r.Type != RefSecret {
		t.Errorf("expected secret type, got %s", r.Type)
	}
	if r.Name != "db_password" {
		t.Errorf("expected db_password, got %s", r.Name)
	}
}

func TestParseVaultFull(t *testing.T) {
	refs := Parse("{{vault:ansible@common:api_key}}")
	if len(refs) != 1 {
		t.Fatalf("expected 1 ref, got %d", len(refs))
	}

	r := refs[0]
	if r.Type != RefVault {
		t.Errorf("expected vault, got %s", r.Type)
	}
	if r.Mount != "ansible" {
		t.Errorf("mount: expected ansible, got %s", r.Mount)
	}
	if r.Path != "common" {
		t.Errorf("path: expected common, got %s", r.Path)
	}
	if r.Field != "api_key" {
		t.Errorf("field: expected api_key, got %s", r.Field)
	}
}

func TestParseVaultMountOnly(t *testing.T) {
	refs := Parse("{{vault:ansible}}")
	r := refs[0]
	if r.Mount != "ansible" || r.Path != "" || r.Field != "" {
		t.Errorf("expected mount=ansible only, got %+v", r)
	}
}

func TestParseVaultMountPath(t *testing.T) {
	refs := Parse("{{vault:ansible@common}}")
	r := refs[0]
	if r.Mount != "ansible" || r.Path != "common" || r.Field != "" {
		t.Errorf("expected mount=ansible path=common, got %+v", r)
	}
}

func TestParseVaultEmpty(t *testing.T) {
	refs := Parse("{{vault:}}")
	r := refs[0]
	if r.Mount != "" || r.Path != "" || r.Field != "" {
		t.Errorf("expected all empty, got %+v", r)
	}
}

func TestParseGCPFull(t *testing.T) {
	refs := Parse("{{gcp:myproject/secret-name:v2}}")
	r := refs[0]
	if r.Type != RefGCP {
		t.Errorf("expected gcp, got %s", r.Type)
	}
	if r.Project != "myproject" || r.Secret != "secret-name" || r.Version != "v2" {
		t.Errorf("got %+v", r)
	}
}

func TestParseGCPNoVersion(t *testing.T) {
	refs := Parse("{{gcp:myproject/secret-name}}")
	r := refs[0]
	if r.Project != "myproject" || r.Secret != "secret-name" || r.Version != "" {
		t.Errorf("got %+v", r)
	}
}

func TestParseGCPProjectOnly(t *testing.T) {
	refs := Parse("{{gcp:myproject}}")
	r := refs[0]
	if r.Project != "myproject" || r.Secret != "" {
		t.Errorf("got %+v", r)
	}
}

func TestParseMultiple(t *testing.T) {
	refs := Parse("curl -H '{{vault:ansible@auth:key}}' -d '{{gcp:proj/data}}' https://api.com")
	if len(refs) != 2 {
		t.Fatalf("expected 2 refs, got %d", len(refs))
	}
	if refs[0].Type != RefVault || refs[1].Type != RefGCP {
		t.Errorf("expected vault+gcp, got %s+%s", refs[0].Type, refs[1].Type)
	}
}

func TestParseNoTemplates(t *testing.T) {
	refs := Parse("plain string with no templates")
	if refs != nil {
		t.Errorf("expected nil, got %v", refs)
	}
}

func TestResolve(t *testing.T) {
	input := "curl -H 'Bearer {{vault:ansible@common:api_key}}' https://api.com/{{secret:endpoint}}"

	result, err := Resolve(input, func(ref Ref) (string, error) {
		switch ref.Type {
		case RefVault:
			return "vault-token-123", nil
		case RefSecret:
			return "v1/data", nil
		default:
			return "", fmt.Errorf("unknown type %s", ref.Type)
		}
	})
	if err != nil {
		t.Fatal(err)
	}

	expected := "curl -H 'Bearer vault-token-123' https://api.com/v1/data"
	if result != expected {
		t.Errorf("expected %q, got %q", expected, result)
	}
}

func TestParseGCPEmpty(t *testing.T) {
	refs := Parse("{{gcp:}}")
	r := refs[0]
	if r.Project != "" || r.Secret != "" || r.Version != "" {
		t.Errorf("expected all empty for gcp:, got %+v", r)
	}
}

func TestResolveNoTemplates(t *testing.T) {
	result, err := Resolve("no templates here", func(ref Ref) (string, error) {
		t.Fatal("resolver should not be called")
		return "", nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if result != "no templates here" {
		t.Errorf("expected unchanged string, got %q", result)
	}
}

// Catches a value holding reference text being resolved again.
func TestResolveDoesNotRescanValues(t *testing.T) {
	values := map[string]string{"a": "{{secret:b}}", "b": "B"}
	got, err := Resolve("{{secret:a}} {{secret:b}}", func(r Ref) (string, error) {
		return values[r.Name], nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if want := "{{secret:b}} B"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestResolveError(t *testing.T) {
	_, err := Resolve("{{secret:fail}}", func(ref Ref) (string, error) {
		return "", fmt.Errorf("boom")
	})
	if want := "resolving {{secret:fail}}: boom"; err == nil || err.Error() != want {
		t.Errorf("err %v, want %q", err, want)
	}
}
