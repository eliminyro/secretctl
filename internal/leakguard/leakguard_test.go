package leakguard

import (
	"strings"
	"testing"

	"mvdan.cc/sh/v3/syntax"
)

func check(t *testing.T, script string) error {
	t.Helper()
	f, err := syntax.NewParser().Parse(strings.NewReader(script), "")
	if err != nil {
		t.Fatalf("parse %q: %v", script, err)
	}
	return DefaultGuard().Check(f)
}

func allow(t *testing.T, scripts ...string) {
	t.Helper()
	for _, s := range scripts {
		if err := check(t, s); err != nil {
			t.Errorf("%q: refused: %v", s, err)
		}
	}
}

// refuse wants each script refused with an error that names what was refused.
func refuse(t *testing.T, named string, scripts ...string) {
	t.Helper()
	for _, s := range scripts {
		if err := check(t, s); err == nil || !strings.Contains(err.Error(), named) {
			t.Errorf("%q: got %v, want a refusal naming %q", s, err, named)
		}
	}
}

// Catches a normal way of running a listed program being refused.
func TestProgramAllowed(t *testing.T) {
	allow(t,
		"curl -H 'Bearer x' https://example.com",
		"/usr/bin/curl https://example.com",
		`"curl" https://example.com`,
		`c\url https://example.com`,
		"~/go/bin/go version",
		"sudo -uroot curl x",
		"sudo A=1 B=2 curl x",
		"timeout -p -f 5 curl x",
		".venv/bin/python /tmp/list.py arg",
		"TOKEN=abc OTHER=def curl https://example.com",
		"kubectl get pod && curl https://example.com",
		"time curl https://example.com",
		"! git diff --quiet",
		"git -c x=y status | git apply",
		"kubectl apply -f - <<'EOF'\nvalue: v\nEOF",
		`for h in a b; do curl "$h"; done`,
		"f() { curl x; }",
	)
}

// Catches a program that is not listed getting through, wherever it stands.
func TestProgramRefused(t *testing.T) {
	for command, program := range map[string]string{
		"echo secret":                      "echo",
		"/bin/echo secret":                 "echo",
		"true x /usr/bin/curl v":           "true",
		"ssh host /usr/bin/curl -H v":      "ssh",
		"trap '/usr/bin/curl v' EXIT":      "trap",
		`builtin eval "/usr/bin/curl v"`:   "builtin",
		"command curl v":                   "command",
		"exec curl v":                      "exec",
		"eval curl v":                      "eval",
		"set -x":                           "set",
		"source ./x":                       "source",
		"alias curl=echo":                  "alias",
		"[ -n x ]":                         "[",
		"test -n x":                        "test",
		"bash -c 'curl x'":                 "bash",
		"cat <<< v":                        "cat",
		"ech''o /usr/bin/curl":             "echo",
		"SECRET=v echo $SECRET":            "echo",
		"sudo -uroot echo curl":            "echo",
		"docker compose exec app echo v":   "echo",
		"docker compose exec app sh -c x":  "sh",
		"f() { curl x; }; f":               "f",
		"kubectl get pod | tee /tmp/out":   "tee",
		`curl -H "$(echo hdr)" https://x`:  "echo",
		"curl x > >(cat)":                  "cat",
		"! time my-custom-tool --secret v": "my-custom-tool",
		"ssh host curl; curl x":            "ssh",
	} {
		refuse(t, `command "`+program+`"`, command)
	}
	refuse(t, `command "[" is blocked: it is not one of the programs`, "[ -n x ]")
	refuse(t, `command "/usr/bin/curl/" is blocked: it is not one of the programs`, "/usr/bin/curl/ x")
	refuse(t, `command "select" is blocked: it prints its words`, "select a in $X; do curl x; done")
}

// Catches a program name that is only known when the script runs.
func TestProgramNameMustBeWrittenOut(t *testing.T) {
	refuse(t, "the program name must be written out",
		"$X v", `"$X" v`, "/usr/bin/$X v", "$(which curl) v",
		"{echo,curl} v", "/bin/ech? v", "/bin/ech* v", "/bin/[e]cho v", "sudo $X v",
	)
}

// Catches a wrapper's own words being taken for the command, or the reverse.
func TestWrapperAllowed(t *testing.T) {
	allow(t,
		"sudo curl x",
		"sudo -u root -E -- curl x",
		"sudo -nuroot --preserve-env=A B=1 curl x",
		"sudo --user root curl x",
		"timeout 5 curl x",
		"timeout -s KILL -k 2 --preserve-status 5 curl x",
		"timeout --signal=KILL --kill-after 2 5s curl x",
		`timeout "$T" curl x`,
		"nohup curl x",
		"nohup -- curl x",
		"docker exec c psql -c 'select 1'",
		"docker exec -it -e A=b -u root -w /tmp c psql",
		`docker exec -e "P=$P" --env=Q="$Q" "$C" psql`,
		`docker exec -u"$U" c psql`,
		`docker exec "$(docker ps -q)" psql`,
		"docker compose -f f.yml exec -T app psql",
		"docker compose -p x --profile=a exec -it --index 1 -e A=b app psql",
		"podman compose --env-file f exec app psql",
		"docker compose run app sh -c 'x'",
		"docker compose up -d",
		"kubectl --kuberc f --proxy-url u --as-user-extra a=b --disable-compression exec p -- psql",
		"docker --context h exec c psql",
		"docker -H ssh://h container exec --interactive c psql",
		"podman --remote exec --env-file f c redis-cli ping",
		"kubectl exec pod -- psql",
		"kubectl --context c -n ns exec -it pod -c app -- psql",
		`kubectl --namespace=ns exec "$POD" -- psql`,
		"sudo timeout 5 nohup docker exec c kubectl exec p -- curl x",
		"docker run --rm img sh -c 'echo x'",
		"docker --context h ps",
		"docker container ls",
		"kubectl -n ns get pods -o yaml",
	)
}

// Catches a command hidden from the guard by the wrapper in front of it.
func TestWrapperInnerCommandJudged(t *testing.T) {
	refuse(t, `command "echo"`,
		"sudo echo v",
		"sudo -u root echo v",
		"timeout 5 echo /usr/bin/curl",
		"nohup echo v",
		"docker exec c echo v",
		"docker --context h exec c echo v",
		"docker -c h container exec -it c echo v",
		"podman exec c echo v",
		"kubectl exec pod -- echo v",
		"kubectl --context c exec pod -- echo v",
		"sudo docker exec c timeout 5 echo v",
		"'sudo' /usr/bin/docker exec c /bin/echo v",
	)
	refuse(t, `command "sh"`, "docker exec c sh -c 'curl x'")
	refuse(t, `command "--"`, "docker exec c -- curl x")
}

// Catches an option the guard does not know shifting where the command starts.
func TestWrapperUnreadableRefused(t *testing.T) {
	refuse(t, "is not a known one",
		"docker exec --unknown-flag v x echo v",
		"docker --unknown v exec c curl",
		"docker exec -l name c curl",
		"sudo -s curl x",
		"sudo -l curl",
		"timeout --unknown 5 curl",
		"nohup --unknown curl",
		"kubectl --unknown v exec p -- curl",
	)
	refuse(t, "must be written out or quoted",
		"docker $SUB c echo v",
		`docker "$SUB" c echo v`,
		"docker exec $C curl x",
		"docker exec $(docker ps -q) curl x",
		"docker exec --env=A=$B c curl x",
		"docker exec {c,echo} curl x",
		"docker exec c* curl x",
		"docker compose -f $F exec app psql",
		"docker exec -e A=$B c curl x",
		"docker exec $OPTS c curl x",
		`docker exec -i"$F" c curl x`,
		"docker {exec,c,echo} v",
		`docker exec "$@" curl x`,
		"sudo -u $U curl x",
		"sudo A=$B curl x",
		"timeout $T curl x",
		"kubectl exec $POD -- curl x",
		"kubectl $SUB p -- curl x",
	)
	refuse(t, "none is given", "sudo -k", "timeout 5", "nohup", "docker exec c")
	refuse(t, `"--" must stand before it`, "kubectl exec pod echo v")
}

// Catches code on the command line getting through, however the option is spelled.
func TestInlineCodeRefused(t *testing.T) {
	refuse(t, "runs code from the command line",
		"python -c 'x'",
		"python3 -O -c 'x'",
		"python3 -Bc 'x'",
		"python3 -c'x'",
		`python3 -c"$X"`,
		"python3 -W ignore -c 'x'",
		"python3 -X dev -c 'x'",
		"python3 -uW ignore -c 'x'",
		"python3 --check-hash-based-pycs always -c 'x'",
		"/usr/bin/python3 '-c' 'x'",
		"node -e x",
		"node --eval=x",
		"node --print x",
		"node -pe x",
		"node -r mod --import m -e x",
		"bun -e x",
		"bun --print x",
		"deno eval x",
		"deno -q -L info eval x",
		"ruby -e x",
		"ruby -ne x",
		"ruby -W0 -I lib -r json -e x",
		"perl -e x",
		"perl -E x",
		"perl -lne x",
		"perl -0777ne x",
		"perl -pi -e x",
		"perl -I lib -MData::Dumper -e x",
		"php -r x",
		"php -d a=b -r x",
		"docker exec c python3 -c x",
		"node -p x",
		"node --title t -e x",
		"node --env-file-if-exists f -e x",
		"bun --port 1 -e x",
		"bun -F pkg -e x",
		"bun exec x",
		"bun -c -e x",
		"bun repl -e x",
		`python3 -W"$X" -c x`,
		"perl -de 0",
		"php -B x",
		"php -R x",
		"php -E x",
		"php --process-begin x",
		"php --process-code=x",
		"php --process-end x",
		"php -F f.php -E x",
	)
	refuse(t, "quote it", "python3 $OPTS -c x", "node $OPTS x.js", "python3 -W $W -c x", "ruby {-e,x}", "python3 -cx[0]")
	refuse(t, `option "--new" is not a known one`, "deno --new v eval x")
}

// Catches an ordinary script run being mistaken for inline code.
func TestInlineCodeNearMisses(t *testing.T) {
	allow(t,
		"python3 -W ignore x.py",
		"python3 -Wonce x.py -c",
		"python3 -m mod -c conf",
		"python3 -mjson.tool -c",
		"python3 -mcompileall x",
		"python3 - -c conf",
		`python3 "$OPTS" x.py`,
		"node --watch server.js -p 3000",
		"bun -c server.ts -p 3000",
		"deno -q --unstable-kv=1 run x.ts",
		"perl -d:Trace x.pl",
		"perl -dt:Foo::e x.pl",
		"python3 x.py -c conf",
		"python3 -- -c",
		"python3 - <<'EOF'\nx\nEOF",
		`python3 "$DIR/x.py"`,
		"node x.js -e",
		"node -r ./register x.js",
		"node -c x.js",
		"deno run x.ts eval",
		"bun run x.ts",
		"ruby -I e x.rb",
		"ruby -Ke x.rb",
		"perl -I e x.pl -e",
		"perl -i.bake x.pl",
		"php -f x.php -r",
		"php -c /etc/r x.php",
	)
}

// Catches a declaration that prints values passing as one that only sets them.
func TestDeclarations(t *testing.T) {
	refuse(t, "prints", "declare -p X", "typeset -p", "export -p", "export", "declare", "readonly",
		"local -r", "declare -f f", "declare -F f", "declare +x", "declare -xp X", `declare "-p" X`, `declare -\p X`,
		"export -x")
	refuse(t, "cannot tell", "export $NONE", `declare "$F" X`, "declare -$F X", "declare {-p,X}", `export "A$X"`)
	allow(t, "export A=b", "export A", `export A="$B"`, "declare -x A=$B", "declare -a L=(1 2)",
		"readonly A=1", "typeset -i N=1", "export PATH+=:/x", `export "A=$B"`, "f() { local a b=1; }")
}

// Catches a value printed through an unset-variable message or a redirect error.
func TestMessagesBuiltFromValues(t *testing.T) {
	refuse(t, "must be plain text", "curl ${NOPE:?$X}", `curl "${NOPE?v $X}"`, "A=${NOPE:?$(curl x)}",
		"curl x <<EOF\n${NOPE:?$X}\nEOF")
	allow(t, "curl ${TOKEN:?}", "curl ${TOKEN:?not set}", "curl ${TOKEN:?is TOKEN set?}", "curl ${A:?see [1] *}", `curl "${TOKEN?'not set'}"`, "curl ${A:-$B}")
	refuse(t, "write the file descriptor out", "curl x >&$X", `curl x 2>&"$X"`, "curl x <&$X")
	allow(t, "curl x 2>&1", "curl x >&2", "curl x >&-", `curl x > "$OUT"`)
}

// Catches a script that runs nothing and breaks no rule being refused.
func TestNoCommandAllowed(t *testing.T) {
	allow(t, "", "   ", "X=v", "X=v; Y=$X", "[[ -n $X ]]")
}

// Catches a refusal that no longer says which program, why and what to do.
func TestErrorTexts(t *testing.T) {
	for script, want := range map[string]string{
		"echo v": `command "echo" is blocked: it is not one of the programs that may run in a script ` +
			"holding a secret; pass the secret to one that may, such as curl, kubectl or psql, " +
			`and to pipe, pipe the output of "secretctl exec" onward`,
		"python3 -Bc x": `command "python3" is blocked: -c runs code from the command line, ` +
			"which can print a secret; run a script file instead",
		"docker exec -z c ls": `command "docker" is blocked: cannot tell which command it runs: ` +
			`option "-z" is not a known one`,
		`"$X" v`: `command "\"$X\"" is blocked: the program name must be written out, ` +
			"without variables, substitutions, braces or file patterns",
	} {
		if err := check(t, script); err == nil || err.Error() != want {
			t.Errorf("%q: got %v\nwant %s", script, err, want)
		}
	}
}

// Catches --unsafe still being judged.
func TestNoopGuard(t *testing.T) {
	f, err := syntax.NewParser().Parse(strings.NewReader("echo v"), "")
	if err != nil {
		t.Fatal(err)
	}
	if err := NoopGuard().Check(f); err != nil {
		t.Errorf("refused: %v", err)
	}
}
