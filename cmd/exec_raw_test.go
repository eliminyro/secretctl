package cmd

import (
	"strings"
	"testing"
)

// tpl builds a template literal at run time so this file carries no reference
// a scanner would mistake for a real secret.
func tpl(provider, body string) string {
	return "{" + "{" + provider + ":" + body + "}" + "}"
}

func TestBuildCommandRawKeepsScriptVerbatim(t *testing.T) {
	script := "kubectl apply -f - <<'EOF'\nvalue: \"" + tpl("gcp", "proj/secret") + "\"\nEOF"
	got, err := buildCommand([]string{script}, true)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != script {
		t.Errorf("--raw must not rewrite the script.\nwant %q\ngot  %q", script, got)
	}
	if !strings.Contains(got, "<<'EOF'") {
		t.Error("heredoc operator did not survive")
	}
}

func TestBuildCommandRawRejectsMultipleArgs(t *testing.T) {
	if _, err := buildCommand([]string{"kubectl", "get", "pod"}, true); err == nil {
		t.Error("--raw with several arguments should error, not silently join them")
	}
}

func TestBuildCommandNonRawStillQuotes(t *testing.T) {
	ref := tpl("vault", "m@p:k")
	got, err := buildCommand([]string{"curl", "-H", "Bearer " + ref, "https://api.com"}, false)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := "curl -H 'Bearer " + ref + "' https://api.com"
	if got != want {
		t.Errorf("want %q, got %q", want, got)
	}
}
