package executor

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/eliminyro/secretctl/internal/leakguard"
	"github.com/eliminyro/secretctl/internal/template"
)

const (
	ref      = "{{secret:v}}"
	otherRef = "{{secret:other}}"
	childOut = "SECRETCTL_TEST_CHILD_OUT"
)

// observed is what a started program received.
type observed struct {
	Args  []string
	V     string
	Stdin string
}

// TestMain doubles as the child program: it records what it was given.
func TestMain(m *testing.M) {
	out := os.Getenv(childOut)
	if out == "" || os.Getenv("SECRETCTL_TEST_CHILD") == "" {
		os.Exit(m.Run())
	}
	stdin, err := io.ReadAll(os.Stdin)
	if err != nil {
		os.Exit(3)
	}
	f, err := os.OpenFile(out, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		os.Exit(3)
	}
	if err := json.NewEncoder(f).Encode(observed{Args: os.Args[1:], V: os.Getenv("V"), Stdin: string(stdin)}); err != nil {
		os.Exit(3)
	}
	os.Exit(0)
}

// expand writes the two test references into a script.
func expand(script string) string {
	return strings.NewReplacer("REF", ref, "OTHER", otherRef).Replace(script)
}

type run struct {
	code    int
	err     error
	lookups []string
	seen    []observed
}

// runScript runs script with "$C" naming the recording child.
func runScript(t *testing.T, script, value string) run {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "seen")
	t.Setenv("C", exe)
	t.Setenv("SECRETCTL_TEST_CHILD", "1")
	t.Setenv(childOut, out)
	t.Setenv("V", "")
	t.Setenv("GORACE", "atexit_sleep_ms=0") // else each child waits 1s on exit

	var r run
	e := New(leakguard.NoopGuard(), func(_ context.Context, got template.Ref) (string, error) {
		r.lookups = append(r.lookups, got.Raw)
		if got.Raw == otherRef {
			return "OTHER-RESOLVED", nil
		}
		return value, nil
	})
	r.code, r.err = e.Run(context.Background(), script)

	f, err := os.Open(out)
	if errors.Is(err, os.ErrNotExist) {
		return r
	}
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	for dec := json.NewDecoder(f); dec.More(); {
		var o observed
		if err := dec.Decode(&o); err != nil {
			t.Fatal(err)
		}
		r.seen = append(r.seen, o)
	}
	return r
}

// Catches a value being split, expanded, truncated or executed in any place
// that accepts a reference.
func TestRunValueIsLiteralText(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir) // something for a stray glob to match
	if err := os.WriteFile("globbed", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	pwned := filepath.Join(dir, "pwned")

	values := []string{
		"a b", "it's", `say "hi"`, "$HOME", "$(touch " + pwned + ")", "`touch " + pwned + "`",
		"x; touch " + pwned, "a #b", "*", "~", "~/x", "{a,b}", `a\b\\c\$d`, `trailing\`,
		"l1\nl2", "\tlead\n\ttab", otherRef, "", "then", "-n", "a–b", "’", "À",
	}

	args := func(a ...string) observed { return observed{Args: a} }
	stdin := func(s string) observed { return observed{Args: []string{}, Stdin: s} }
	env := func(v string) observed { return observed{Args: []string{}, V: v} }
	whole := func(v string) []observed { return []observed{args(v)} }
	positions := []struct {
		name, script string
		want         func(v string) []observed
	}{
		{"argument", `"$C" REF`, whole},
		{"inside a word", `"$C" a=REF/z`, func(v string) []observed { return []observed{args("a=" + v + "/z")} }},
		{"after a variable", `P=p; "$C" $PREF "$PREF"`, func(v string) []observed { return []observed{args("p"+v, "p"+v)} }},
		{"double quoted", `"$C" "x REF y"`, func(v string) []observed { return []observed{args("x " + v + " y")} }},
		{"single quoted", `"$C" 'x REF y'`, func(v string) []observed { return []observed{args("x " + v + " y")} }},
		{"dollar single quoted", `"$C" $'x\tREF\ty'`, func(v string) []observed { return []observed{args("x\t" + v + "\ty")} }},
		{"dollar double quoted", `"$C" $"x REF"`, func(v string) []observed { return []observed{args("x " + v)} }},
		{"quoted brace", `"$C" '{a,b}REF'`, func(v string) []observed { return []observed{args("{a,b}" + v)} }},
		{"assignment before command", `V=REF "$C"`, func(v string) []observed { return []observed{env(v)} }},
		{"assignment alone", `V=REF; export V; "$C"`, func(v string) []observed { return []observed{env(v)} }},
		{"append", `export V=a; V+=REF; "$C"`, func(v string) []observed { return []observed{env("a" + v)} }},
		{"export", `export V=REF; "$C"`, func(v string) []observed { return []observed{env(v)} }},
		{"declare", `declare -x V=REF; "$C"`, func(v string) []observed { return []observed{env(v)} }},
		{"local", `f() { local X=REF; "$C" "$X"; }; f`, whole},
		{"typeset", `typeset X=REF; "$C" "$X"`, whole},
		{"readonly", `readonly X=REF; "$C" "$X"`, whole},
		{"array element", `a=(REF z); "$C" "${a[@]}"`, func(v string) []observed { return []observed{args(v, "z")} }},
		{"array append", `a=(); a+=(REF); "$C" "${a[0]}"`, whole},
		{"indexed assignment", `a[1]=REF; "$C" "${a[1]}"`, whole},
		{"heredoc", "\"$C\" <<EOF\na REF b\nEOF", func(v string) []observed { return []observed{stdin("a " + v + " b\n")} }},
		{"quoted heredoc", "\"$C\" <<'EOF'\na REF b\nEOF", func(v string) []observed { return []observed{stdin("a " + v + " b\n")} }},
		{"JSON heredoc", "\"$C\" <<EOF\n{\"a\":1,\"b\":\"REF\"}\nEOF", func(v string) []observed {
			return []observed{stdin(`{"a":1,"b":"` + v + "\"}\n")}
		}},
		{"tab heredoc", "\"$C\" <<-EOF\n\ta REF\tb\n\tEOF", func(v string) []observed { return []observed{stdin("a " + v + "\tb\n")} }},
		{"tab heredoc after a variable", "H=h; \"$C\" <<-EOF\n\t$HREF\tb\n\tEOF", func(v string) []observed {
			return []observed{stdin("h" + v + "\tb\n")}
		}},
		{"here-string", `"$C" <<<REF`, func(v string) []observed { return []observed{stdin(v + "\n")} }},
		{"for list", `for i in REF z; do "$C" "$i"; done`, func(v string) []observed { return []observed{args(v), args("z")} }},
		{"command substitution", `x=$("$C" REF)`, whole},
		{"substitution inside an expansion", `"$C" ${NOPE:-x $("$C" REF)}`, func(v string) []observed {
			return []observed{args(v), args("x")}
		}},
		{"substitution inside a test", `[[ x =~ $("$C" REF) ]]; true`, whole},
		{"function and pipeline", `f() { (true | "$C" REF); }; f`, whole},
	}

	for _, p := range positions {
		t.Run(p.name, func(t *testing.T) {
			for _, v := range values {
				r := runScript(t, strings.ReplaceAll(p.script, "REF", ref), v)
				if r.err != nil || r.code != 0 {
					t.Fatalf("value %q: code %d, err %v", v, r.code, r.err)
				}
				if want := p.want(v); !reflect.DeepEqual(r.seen, want) {
					t.Errorf("value %q: programs got %#v, want %#v", v, r.seen, want)
				}
				if !reflect.DeepEqual(r.lookups, []string{ref}) {
					t.Errorf("value %q: lookups %q, want one for %s", v, r.lookups, ref)
				}
			}
		})
	}
	if _, err := os.Stat(pwned); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a value was executed: stat %s: %v", pwned, err)
	}
}

// Catches a reference reaching a place that reads it as something else than
// text, or being dropped, looked up or half-run there.
func TestRunRefusesOtherPlaces(t *testing.T) {
	for _, script := range []string{
		// command name
		`REF arg`,
		// ${…}
		`: ${REF}`,
		`"$C" ${X:-REF}`,
		`"$C" "${X:-REF}"`,
		`"$C" ${X:+REF}`,
		`X=a; "$C" "${X/a/REF}"`,
		`X=a; "$C" "${X#REF}"`,
		`: ${x:?REF}`,
		`: ${x^^REF}`,
		`: ${a[REF]}`,
		`: ${x:REF}`,
		// tests and case
		`[[ a == REF ]]`,
		`[[ a =~ REF ]]`,
		`[[ -n REF ]]`,
		`case x in REF) ;; esac`,
		`case REF in x) ;; esac`,
		// redirect targets
		`: > REF`,
		`: < REF`,
		`: >&REF`,
		`: <&REF`,
		// arithmetic
		`: $((REF + 1))`,
		`: $(("REF" + 1))`,
		`((REF))`,
		`let x=REF`,
		`for ((i = REF; i < 1; i++)); do :; done`,
		// names, indexes, delimiters, patterns
		`$REF`,
		`REF=1`,
		`REF() { :; }`,
		`for REF in a; do :; done`,
		`export REF`,
		`a[REF]=1`,
		`a=([REF]=1)`,
		"cat <<REF\nbody\nREF",
		`[[ a == @(REF) ]]`,
		// declarations
		`export "N=REF"`,
		`declare 'N=REF'`,
		`declare -n R=REF`,
		`f() { local -n R=REF; }; f`,
		`f=-n; declare $f R=REF`,
		`declare "-n" R=REF`,
		`nameref R=REF`,
		`declare +n R=REF`,
		`declare -xn R=REF`,
		`declare -n -x R=REF`,
		`declare \-n R=REF`,
		`declare $'\x2dn' R=REF`,
		`f=n; declare -$f R=REF`,
		`f=n; declare "-$f" R=REF`,
		`declare {-n,-g} R=REF`,
		`declare ""{-n,-g} R=REF`,
		`export "x"REF`,
		// brace expansion
		`"$C" {REF,z}`,
		`"$C" REF{1..3}`,
		`"$C" {a..b,REF}`,
		`"$C" {x..y,REF`,
		`"$C" {a,b}"REF"`,
		`for x in {REF,z}; do :; done`,
		`a=({REF,z})`,
		`H=h; "$C" https://u:REF@$H/{a,b}`,
		// every occurrence counts
		`"$C" REF $((OTHER))`,
		`P=p; "$C" ${PREF}`,
		`"$C" REF $((REF))`,
		`"$C" $REF # REF`,
	} {
		t.Run(script, func(t *testing.T) {
			named := ref
			if strings.Contains(script, "OTHER") {
				named = otherRef
			}
			r := runScript(t, `"$C" first; `+expand(script), "hidden-value")
			if r.code != 1 || r.err == nil || !strings.Contains(r.err.Error(), named+" cannot stand") {
				t.Errorf("code %d, err %v", r.code, r.err)
			}
			if len(r.lookups) != 0 || len(r.seen) != 0 {
				t.Errorf("lookups %q, programs %#v; want none", r.lookups, r.seen)
			}
		})
	}
}

// Catches a refusal that does not tell the user how to get the command through.
func TestRunRefusalSaysWhatToWrite(t *testing.T) {
	for script, hint := range map[string]string{
		`[[ a == REF ]]`:   `(NAME=` + ref + `, then use "$NAME")`,
		`export "N=REF"`:   `export NAME=` + ref + `, without quotes`,
		`"$C" {REF,z}`:     `quote the braces`,
		`"$C" REF*`:        `quote the word`,
		`REF arg`:          ref + ` cannot stand there: a reference cannot be the command name`,
		`declare -n R=REF`: `with -n, or an option that may be -n, declare takes a variable name`,
	} {
		r := runScript(t, strings.ReplaceAll(script, "REF", ref), "v")
		if r.err == nil || !strings.Contains(r.err.Error(), hint) {
			t.Errorf("%s: err %v, want it to hold %q", script, r.err, hint)
		}
	}
}

// Catches a commented-out reference failing the run or costing a lookup.
func TestRunIgnoresReferencesInComments(t *testing.T) {
	script := `# REF
if false; then # REF
	:
# REF
else # REF
	"$C" a # REF
# REF
fi
case x in # REF
x) # REF
	true ;; # REF
# REF
y) true ;; # REF
# REF
esac
a=( # REF
	1 # REF
)
true && # REF
	{ true; # REF
	} | # REF
	true
x=$(true # REF
)
# REF`
	r := runScript(t, strings.ReplaceAll(script, "REF", ref), "value")
	if r.err != nil || r.code != 0 {
		t.Fatalf("code %d, err %v", r.code, r.err)
	}
	if len(r.lookups) != 0 || len(r.seen) != 1 {
		t.Errorf("lookups %q, programs %#v", r.lookups, r.seen)
	}
}

// Catches repeated lookups of one reference and values crossing between references.
func TestRunResolvesEachReferenceOnce(t *testing.T) {
	r := runScript(t, `"$C" `+ref+` `+otherRef+` `+ref+`; "$C" `+ref+` # `+otherRef, "val")
	if r.err != nil {
		t.Fatal(r.err)
	}
	if want := []string{ref, otherRef}; !reflect.DeepEqual(r.lookups, want) {
		t.Errorf("lookups %q, want %q", r.lookups, want)
	}
	want := []observed{{Args: []string{"val", "OTHER-RESOLVED", "val"}}, {Args: []string{"val"}}}
	if !reflect.DeepEqual(r.seen, want) {
		t.Errorf("programs got %#v, want %#v", r.seen, want)
	}
}

// Catches a reference losing its parts on the way to the resolver, and the
// default guard refusing a normal command because of the marker.
func TestRunPassesReferenceToResolver(t *testing.T) {
	for _, want := range []template.Ref{
		{Raw: "{{secret:db}}", Type: template.RefSecret, Provider: "secret", Name: "db"},
		{Raw: "{{gcp:proj/name:3}}", Type: template.RefGCP, Provider: "gcp", Project: "proj", Secret: "name", Version: "3"},
		{Raw: "{{vault:m@a/b:f}}", Type: template.RefVault, Provider: "vault", Mount: "m", Path: "a/b", Field: "f"},
	} {
		var got template.Ref
		e := New(leakguard.DefaultGuard(), func(_ context.Context, r template.Ref) (string, error) {
			got = r
			return "v", nil
		})
		code, err := e.Run(context.Background(), "git -c x.y="+want.Raw+" --version >/dev/null")
		if err != nil || code != 0 {
			t.Fatalf("%s: code %d, err %v", want.Raw, code, err)
		}
		if got != want {
			t.Errorf("resolver got %+v, want %+v", got, want)
		}
	}
}

// Catches a command the guard and the interpreter would split differently, a
// guard that lets a blocked command through, and a marker in its message.
func TestRunRefusedBeforeLookup(t *testing.T) {
	for script, prefix := range map[string]string{
		`curl "${X:-REF"'"}" ; echo REF #'`:          "parsing command: " + ref + " cannot stand there",
		`curl REF; echo REF`:                         `leak guard: command "echo" is blocked`,
		`curl {{secret:a'}} ; echo hi {{secret:b'}}`: `leak guard: command "echo" is blocked`,
		`timeout 5 REF`:                              `leak guard: command "` + ref + `"`,
	} {
		t.Run(script, func(t *testing.T) {
			lookups := 0
			e := New(leakguard.DefaultGuard(), func(context.Context, template.Ref) (string, error) {
				lookups++
				return "v", nil
			})
			code, err := e.Run(context.Background(), expand(script))
			if code != 1 || err == nil || !strings.HasPrefix(err.Error(), prefix) || lookups != 0 {
				t.Errorf("code %d, err %v, lookups %d", code, err, lookups)
			}
		})
	}
}

// Catches a failed redirect printing its path, which may be a value, a handler
// that breaks redirects which can be opened, and one hiding paths without a secret.
func TestRunRedirectErrorHidesPath(t *testing.T) {
	dir := t.TempDir()
	for name, c := range map[string]struct {
		script string
		fails  bool
		named  bool // the script holds no reference, so the message names the file
	}{
		"read":         {`git --version < "$X"`, true, false},
		"write":        {`git --version > "$X"`, true, false},
		"all":          {`git --version &>> "$X"`, true, false},
		"file":         {`git --version > "$OK"; git --version < "$OK" >/dev/null`, false, false},
		"no reference": {`git --version < "$OK.missing/name"`, true, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("OK", filepath.Join(dir, "ok"))
			read, write, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			stderr := os.Stderr
			os.Stderr = write
			defer func() { os.Stderr = stderr }()
			e := New(leakguard.DefaultGuard(), func(context.Context, template.Ref) (string, error) {
				return filepath.Join(dir, "missing", "s3cret"), nil
			})
			script := c.script
			if !c.named {
				script = "X=" + ref + "; " + script
			}
			code, runErr := e.Run(context.Background(), script)
			os.Stderr = stderr
			if err := write.Close(); err != nil {
				t.Fatal(err)
			}
			printed, err := io.ReadAll(read)
			if err != nil {
				t.Fatal(err)
			}
			if runErr != nil || (code != 0) != c.fails {
				t.Errorf("code %d, err %v", code, runErr)
			}
			if strings.Contains(string(printed), "s3cret") {
				t.Errorf("value printed: %s", printed)
			}
			if c.named && !strings.Contains(string(printed), "missing/name") {
				t.Errorf("message %q does not name the file", printed)
			}
			if c.fails && !c.named && !strings.Contains(string(printed), "open file: ") {
				t.Errorf("message %q does not say the open failed", printed)
			}
		})
	}
}

// Catches a reference that is only commented out waking the leak guard.
func TestRunCommentOnlyReferenceSkipsGuard(t *testing.T) {
	e := New(leakguard.DefaultGuard(), nil)
	if code, err := e.Run(context.Background(), "echo hi >/dev/null # "+ref); code != 0 || err != nil {
		t.Errorf("code %d, err %v", code, err)
	}
}

// Catches a lookup the caller cannot cancel.
func TestRunGivesResolverTheContext(t *testing.T) {
	type key struct{}
	var got any
	e := New(leakguard.NoopGuard(), func(ctx context.Context, _ template.Ref) (string, error) {
		got = ctx.Value(key{})
		return "v", nil
	})
	if _, err := e.Run(context.WithValue(context.Background(), key{}, "x"), "true "+ref); err != nil {
		t.Fatal(err)
	}
	if got != "x" {
		t.Errorf("context value %v, want x", got)
	}
}

// Catches a value reaching file-name matching, which panics on some characters.
func TestRunFilePatternWords(t *testing.T) {
	for _, word := range []string{
		`REF*`, `REF?`, `x-[REF`, `x-[REF]`, `https://h/x?k=REF`, `REF/x*`, `"x"REF*`, `*"REF"`, `$HOMEREF*`, `x\?REF`, `\*REF`, `x\[REF`, `@(a)REF`,
	} {
		scripts := []string{`"$C" ` + word, `for i in ` + word + `; do :; done`}
		if !strings.Contains(word, "[") { // in an array element, [ starts an index
			scripts = append(scripts, `a=(`+word+`)`)
		}
		for _, script := range scripts {
			r := runScript(t, expand(script), "v")
			if r.err == nil || !strings.Contains(r.err.Error(), ref+" cannot stand in a word with an unquoted") || len(r.lookups) != 0 {
				t.Errorf("%s: err %v, lookups %q", script, r.err, r.lookups)
			}
		}
	}
	for _, v := range []string{"a–b", "’", "À"} {
		for script, want := range map[string]observed{
			`"$C" 'REF*'`:              {Args: []string{v + "*"}},
			`"$C" "https://h/x?k=REF"`: {Args: []string{"https://h/x?k=" + v}},
			`"$C" "[REF"`:              {Args: []string{"[" + v}},
			`X=REF*; "$C" "$X"`:        {Args: []string{v + "*"}},
			`"$C" <<<REF*`:             {Args: []string{}, Stdin: v + "*\n"},
		} {
			r := runScript(t, expand(script), v)
			if r.err != nil || !reflect.DeepEqual(r.seen, []observed{want}) {
				t.Errorf("%s with %q: err %v, programs %#v", script, v, r.err, r.seen)
			}
		}
	}
}

// Catches an interpreter panic crashing the process and printing the value.
func TestRunRecoversInterpreterPanic(t *testing.T) {
	r := runScript(t, expand(`X=REF; case x in $X) ;; esac`), "hidden’value")
	want := "executing: the shell interpreter crashed, so the command did not complete"
	if r.code != 1 || r.err == nil || r.err.Error() != want {
		t.Errorf("code %d, err %v", r.code, r.err)
	}
}

// Catches a word wrongly taken for brace expansion, a file pattern or a nameref.
func TestRunAcceptsLookalikes(t *testing.T) {
	for script, want := range map[string]observed{
		`"$C" {a,b} REF`:           {Args: []string{"a", "b", "a b"}},
		`"$C" x{REF}y`:             {Args: []string{"x{a b}y"}},
		`P=p; "$C" $PREFz`:         {Args: []string{"pa bz"}},
		`"$C" u:REF:REF@h`:         {Args: []string{"u:a b:a b@h"}},
		`export "N=x" V=REF; "$C"`: {Args: []string{}, V: "a b"},
	} {
		r := runScript(t, expand(script), "a b")
		if r.err != nil || !reflect.DeepEqual(r.seen, []observed{want}) {
			t.Errorf("%s: err %v, programs %#v", script, r.err, r.seen)
		}
	}
}

// Catches a value the interpreter would panic on, printing it.
func TestRunRefusesBinaryValues(t *testing.T) {
	for _, value := range []string{"hidden\x00value", "hidden\xffvalue"} {
		r := runScript(t, `"$C" first; "$C" `+ref, value)
		want := "resolving templates: " + ref + ": the value holds a NUL byte or invalid UTF-8 and cannot be used in a command"
		if r.code != 1 || r.err == nil || r.err.Error() != want {
			t.Errorf("%q: code %d, err %v", value, r.code, r.err)
		}
		if len(r.seen) != 0 {
			t.Errorf("%q: programs %#v, want none", value, r.seen)
		}
	}
}

// Catches the internal marker leaking into a syntax error, and lookups before it.
func TestRunSyntaxErrorShowsReference(t *testing.T) {
	r := runScript(t, "cat <<E"+ref+"\nx", "hidden-value")
	if r.code != 1 || r.err == nil || !strings.Contains(r.err.Error(), ref) || strings.Contains(r.err.Error(), "sctl") {
		t.Errorf("error must quote %s as written: code %d, %v", ref, r.code, r.err)
	}
	if len(r.lookups) != 0 {
		t.Errorf("lookups before a syntax error: %q", r.lookups)
	}
}

// Catches an earlier value appearing in a later lookup's error.
func TestRunLookupErrorHasNoValue(t *testing.T) {
	down := errors.New("vault down")
	e := New(leakguard.NoopGuard(), func(_ context.Context, got template.Ref) (string, error) {
		if got.Raw == otherRef {
			return "", down
		}
		return "hidden-value", nil
	})
	_, err := e.Run(context.Background(), "true "+ref+" "+otherRef)
	if !errors.Is(err, down) {
		t.Fatalf("err %v, want the resolver's", err)
	}
	if want := "resolving templates: resolving " + otherRef + ": vault down"; err.Error() != want {
		t.Errorf("err %q, want %q", err, want)
	}
}

// Catches the program's exit code being lost once values are inserted.
func TestRunExitCodeWithReference(t *testing.T) {
	r := runScript(t, `"$C" `+ref+`; exit 42`, "v")
	if r.err != nil || r.code != 42 {
		t.Errorf("code %d, err %v", r.code, r.err)
	}
}
