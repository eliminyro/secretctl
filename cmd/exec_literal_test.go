package cmd

import (
	"context"
	"io"
	"os"
	"testing"

	"github.com/eliminyro/secretctl/internal/executor"
	"github.com/eliminyro/secretctl/internal/leakguard"
	"github.com/eliminyro/secretctl/internal/template"
)

// Catches the re-quoted argument form changing a value on its way to the program.
func TestExecArgsFormKeepsValue(t *testing.T) {
	const value = `a'b "c" $HOME; * \`
	command, err := buildCommand([]string{"printf", "[%s]", "it's {{secret:v}}"}, false)
	if err != nil {
		t.Fatal(err)
	}

	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout := os.Stdout
	os.Stdout = write
	defer func() { os.Stdout = stdout }()

	e := executor.New(leakguard.NoopGuard(), func(context.Context, template.Ref) (string, error) {
		return value, nil
	})
	code, runErr := e.Run(context.Background(), command)
	os.Stdout = stdout
	if err := write.Close(); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(read)
	if err != nil {
		t.Fatal(err)
	}
	if code != 0 || runErr != nil {
		t.Fatalf("code %d, err %v", code, runErr)
	}
	if want := "[it's " + value + "]"; string(got) != want {
		t.Errorf("printed %q, want %q", got, want)
	}
}
