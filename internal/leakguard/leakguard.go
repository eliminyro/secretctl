// Package leakguard keeps a script that holds a secret from printing it by
// mistake. It is a safety net, not a sandbox.
package leakguard

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// programs are the names that may run in a script holding a secret. ssh is
// absent: its remote command is out of reach of this check.
var programs = strings.Fields(`curl wget kubectl helm ansible ansible-playbook ansible-vault
	docker podman sshpass scp rsync psql mysql mongosh redis-cli openssl htpasswd aws gcloud az
	terraform tofu vault consul gh glab git npm pip go cargo python python3 node deno bun ruby
	perl php`)

// Guard checks the programs a script holding a secret would run.
type Guard struct {
	noop bool
}

// DefaultGuard creates a Guard that enforces the program list.
func DefaultGuard() *Guard { return &Guard{} }

// NoopGuard creates a Guard that allows everything. Used with --unsafe.
func NoopGuard() *Guard { return &Guard{noop: true} }

// Check returns nil if everything in the script is allowed, or an error naming
// the first thing that is not. Every command counts, with a secret or without.
func (g *Guard) Check(script *syntax.File) error {
	if g.noop {
		return nil
	}
	var err error
	syntax.Walk(script, func(node syntax.Node) bool {
		if err != nil {
			return false
		}
		switch n := node.(type) {
		case *syntax.CallExpr:
			if len(n.Args) > 0 {
				err = checkCommand(n.Args)
			}
		case *syntax.DeclClause:
			err = checkDecl(n)
		case *syntax.ParamExp:
			err = checkParam(n)
		case *syntax.Redirect:
			err = checkRedirect(n)
		case *syntax.ForClause:
			if n.Select {
				err = blocked("select", "it prints its words; use for instead")
			}
		}
		return err == nil
	})
	return err
}

// checkCommand judges the program that args run, looking through wrappers.
func checkCommand(args []*syntax.Word) error {
	first := scan(args[0])
	if !first.whole || !first.single {
		return blocked(source(args[0]), "the program name must be written out, "+
			"without variables, substitutions, braces or file patterns")
	}
	name := first.text[strings.LastIndex(first.text, "/")+1:]
	if name == "" {
		name = first.text // nothing follows the last slash: show the word
	}

	command, wraps, err := inner(name, args[1:])
	switch {
	case err != nil:
		return blocked(name, "cannot tell which command it runs: "+err.Error())
	case wraps && len(command) == 0:
		return blocked(name, "cannot tell which command it runs: none is given")
	case wraps:
		return checkCommand(command)
	case !slices.Contains(programs, name):
		return blocked(name, "it is not one of the programs that may run in a script holding a secret; "+
			"pass the secret to one that may, such as curl, kubectl or psql, "+
			`and to pipe, pipe the output of "secretctl exec" onward`)
	}
	if why := inlineCode(name, args[1:]); why != "" {
		return blocked(name, why)
	}
	return nil
}

func blocked(name, why string) error {
	return fmt.Errorf("command %q is blocked: %s", name, why)
}

// checkDecl refuses declarations that print variables or functions.
func checkDecl(decl *syntax.DeclClause) error {
	name := decl.Variant.Value
	operands := 0
	for _, as := range decl.Args {
		if as.Name != nil {
			operands++
			continue
		}
		w := scan(as.Value)
		switch {
		case !w.single, !w.whole && (strings.HasPrefix(w.text, "-") || !strings.Contains(w.text, "=")):
			return blocked(name, "cannot tell whether "+source(as.Value)+" makes it print; "+
				"write the variable name out")
		case strings.HasPrefix(w.text, "-"):
			if strings.ContainsAny(w.text, "pfF") {
				return blocked(name, w.text+" prints variables or functions with their values")
			}
		case !strings.HasPrefix(w.text, "+"):
			operands++
		}
	}
	if operands == 0 {
		return blocked(name, "with no variable named it prints variables with their values")
	}
	return nil
}

// checkParam refuses a ${x:?word} whose message could hold a value.
func checkParam(param *syntax.ParamExp) error {
	exp := param.Exp
	if exp == nil || exp.Word == nil || (exp.Op != syntax.ErrorUnset && exp.Op != syntax.ErrorUnsetOrNull) {
		return nil
	}
	if scan(exp.Word).whole {
		return nil
	}
	return fmt.Errorf("the message of ${%s%s…} is blocked: it is printed, so it must be plain text",
		param.Param.Value, exp.Op)
}

// checkRedirect refuses >& and <& with a built target, which error messages show.
func checkRedirect(r *syntax.Redirect) error {
	if (r.Op != syntax.DplOut && r.Op != syntax.DplIn) || scan(r.Word).whole {
		return nil
	}
	return fmt.Errorf("redirect %s%s is blocked: write the file descriptor out", r.Op, source(r.Word))
}

// word is what is known about a script word before it runs.
type word struct {
	text   string // literal text up to the first expansion, quotes removed
	whole  bool   // text is all of the word
	single bool   // the word always expands to exactly one argument
}

func scan(w *syntax.Word) word {
	braced := *w
	if syntax.SplitBraces(&braced) && slices.ContainsFunc(braced.Parts, func(part syntax.WordPart) bool {
		_, ok := part.(*syntax.BraceExp)
		return ok
	}) {
		return word{}
	}
	s := word{whole: true, single: true}
	s.read(w.Parts, false)
	return s
}

// escaped matches what a backslash quotes, inside double quotes or not.
var escaped = map[bool]*regexp.Regexp{
	false: regexp.MustCompile(`\\(.)`),
	true:  regexp.MustCompile("\\\\([$`\"\\\\])"),
}

func (s *word) add(text string) {
	if s.whole {
		s.text += text
	}
}

func (s *word) read(parts []syntax.WordPart, quoted bool) {
	for _, part := range parts {
		switch p := part.(type) {
		case *syntax.Lit:
			if !quoted && p.Value != "[" && strings.ContainsAny(p.Value, "*?[") {
				s.single = false
			}
			s.add(escaped[quoted].ReplaceAllString(p.Value, "$1"))
		case *syntax.SglQuoted:
			s.whole = s.whole && (!p.Dollar || !strings.Contains(p.Value, `\`))
			s.add(p.Value)
		case *syntax.DblQuoted:
			s.read(p.Parts, true)
		case *syntax.ParamExp:
			s.whole = false
			s.single = s.single && quoted && !isList(p)
		case *syntax.ProcSubst:
			s.whole = false
		default:
			s.whole = false
			s.single = s.single && quoted
		}
	}
}

// isList reports whether a quoted expansion may still give several words.
func isList(p *syntax.ParamExp) bool {
	if p.Param.Value == "@" || p.Names != 0 {
		return true
	}
	index, ok := p.Index.(*syntax.Word)
	return ok && index.Lit() == "@"
}

// source returns a word as written, for error messages.
func source(w *syntax.Word) string {
	var b strings.Builder
	if err := syntax.NewPrinter().Print(&b, w); err != nil {
		return "?"
	}
	return b.String()
}

// options lists what a wrapper takes before the command it runs.
type options struct {
	flags, values []string // without and with a value
}

func list(flags, values string) options {
	return options{strings.Fields(flags), strings.Fields(values)}
}

var (
	sudoOptions = list(`-A -b -B -E -H -i -K -k -n -N -P -S --askpass --background --login
		--non-interactive --preserve-env --reset-timestamp --set-home --stdin`,
		`-C -D -g -G -h -p -R -r -t -T -u -U --chdir --group --host --prompt --user`)
	timeoutOptions = list("-f -p -v --foreground --preserve-status --verbose", "-k -s --kill-after --signal")
	dockerOptions  = list("-D -r -v --debug --help --remote --syslog --tls --tlsverify --version",
		`-c -H -l --cgroup-manager --config --connection --context --events-backend --host --identity
		--log-level --namespace --root --runroot --runtime --storage-driver --storage-opt --tlscacert
		--tlscert --tlskey --tmpdir --url`)
	dockerExecOptions = list("-d -i -t --detach --interactive --privileged --tty",
		"-e -u -w --detach-keys --env --env-file --user --workdir")
	composeOptions = list("--all-resources --compatibility --dry-run --help",
		"-f -p --ansi --env-file --file --parallel --profile --progress --project-directory --project-name")
	composeExecOptions = list("-d -i -t -T --detach --interactive --no-TTY --no-tty --privileged --tty",
		"-e -u -w --env --index --user --workdir")
	kubectlOptions = list(`--disable-compression --help --insecure-skip-tls-verify --match-server-version
		--warnings-as-errors`,
		`-n -s -v --as --as-group --as-uid --as-user-extra --cache-dir --certificate-authority
		--client-certificate --client-key --cluster --context --kubeconfig --kuberc
		--log-flush-frequency --namespace --password --profile --profile-output --proxy-url
		--request-timeout --server --tls-server-name --token --user --username --v --vmodule`)
)

var errNotWritten = errors.New("a word before it must be written out or quoted")

// skip returns the arguments after the leading options and n operands.
func (o options) skip(args []*syntax.Word, n int) ([]*syntax.Word, error) {
	for len(args) > 0 {
		w := scan(args[0])
		if !strings.HasPrefix(w.text, "-") || (w.whole && w.text == "-") {
			break
		}
		if !w.single {
			return nil, errNotWritten
		}
		args = args[1:]
		if w.whole && w.text == "--" {
			break
		}
		next, err := o.takesNext(w)
		if err != nil {
			return nil, err
		}
		if next && len(args) > 0 {
			if !scan(args[0]).single {
				return nil, errNotWritten
			}
			args = args[1:]
		}
	}
	return operands(args, n)
}

// takesNext reports whether the option in w has the following word as its value.
func (o options) takesNext(w word) (bool, error) {
	if strings.HasPrefix(w.text, "--") {
		name, _, attached := strings.Cut(w.text, "=")
		switch {
		case !attached && !w.whole:
			return false, errNotWritten
		case slices.Contains(o.values, name):
			return !attached, nil
		case slices.Contains(o.flags, name):
			return false, nil
		}
		return false, fmt.Errorf("option %q is not a known one", w.text)
	}
	for i := 1; i < len(w.text); i++ {
		option := "-" + w.text[i:i+1]
		if slices.Contains(o.values, option) {
			return i == len(w.text)-1 && w.whole, nil
		}
		if !slices.Contains(o.flags, option) {
			return false, fmt.Errorf("option %q is not a known one", w.text)
		}
	}
	if !w.whole {
		return false, errNotWritten
	}
	return false, nil
}

// operands drops n words that are not part of the inner command.
func operands(args []*syntax.Word, n int) ([]*syntax.Word, error) {
	for ; n > 0 && len(args) > 0; n-- {
		if !scan(args[0]).single {
			return nil, errNotWritten
		}
		args = args[1:]
	}
	return args, nil
}

// inner returns the command that name runs, and whether it runs one.
func inner(name string, args []*syntax.Word) (_ []*syntax.Word, wraps bool, err error) {
	switch name {
	case "sudo":
		args, err = sudoOptions.skip(args, 0)
		// NAME=value words set the command's environment.
		for err == nil && len(args) > 0 && strings.Contains(scan(args[0]).text, "=") {
			args, err = operands(args, 1)
		}
		return args, true, err
	case "timeout":
		args, err = timeoutOptions.skip(args, 1) // the duration
		return args, true, err
	case "nohup":
		args, err = options{}.skip(args, 0)
		return args, true, err
	case "docker", "podman":
		sub, args, err := subcommand(dockerOptions, args)
		if err == nil && sub == "container" {
			sub, args, err = subcommand(options{}, args)
		}
		exec := dockerExecOptions
		if err == nil && sub == "compose" {
			sub, args, err = subcommand(composeOptions, args)
			exec = composeExecOptions
		}
		if err != nil || sub != "exec" {
			return nil, false, err
		}
		args, err = exec.skip(args, 1) // the container or service
		return args, true, err
	case "kubectl":
		sub, args, err := subcommand(kubectlOptions, args)
		if err != nil || sub != "exec" {
			return nil, false, err
		}
		for i, arg := range args {
			w := scan(arg)
			if w.whole && w.text == "--" {
				return args[i+1:], true, nil
			}
			if !w.single {
				return nil, true, errNotWritten
			}
		}
		return nil, true, errors.New(`"--" must stand before it`)
	}
	return nil, false, nil
}

// subcommand skips the options and returns the next word, which must be written
// out, and what follows it.
func subcommand(o options, args []*syntax.Word) (string, []*syntax.Word, error) {
	args, err := o.skip(args, 0)
	if err != nil || len(args) == 0 {
		return "", nil, err
	}
	w := scan(args[0])
	if !w.whole || !w.single {
		return "", nil, errNotWritten
	}
	return w.text, args[1:], nil
}

// interpreter lists the options that matter for finding inline code.
type interpreter struct {
	code, value []string // options or subcommands that run code, options with a value
	rest, end   string   // short options with an attached value, or that end the options
	flags       []string // if set, any other option before the script is refused
}

func language(code, value, rest, end string) interpreter {
	return interpreter{code: strings.Fields(code), value: strings.Fields(value), rest: rest, end: end}
}

var (
	python       = language("-c", "-Q -W -X --check-hash-based-pycs", "", "m")
	interpreters = map[string]interpreter{
		"python":  python,
		"python3": python,
		"node": language("-e -p --eval --print", `-C -r --allow-fs-read --allow-fs-write
			--bench-isolation --bench-name-pattern --bench-reporter --bench-reporter-destination
			--bench-samples --bench-warmup --build-sea --build-snapshot-config --conditions --config-file
			--cpu-prof-dir --cpu-prof-interval --cpu-prof-name --debug-port --diagnostic-dir
			--disable-proto --disable-warning --dns-result-order --env-file --env-file-if-exists
			--experimental-config-file --experimental-loader --experimental-package-map
			--experimental-sea-config --experimental-test-isolation --experimental-test-tag-filter
			--heap-prof-dir --heap-prof-interval --heap-prof-name --heapsnapshot-near-heap-limit
			--heapsnapshot-signal --icu-data-dir --import --input-type --inspect-port
			--inspect-publish-uid --loader --localstorage-file --max-http-header-size
			--max-old-space-size-percentage --network-family-autoselection-attempt-timeout
			--openssl-config --process-timeout --redirect-warnings --report-dir --report-directory
			--report-filename --report-signal --require --run --secure-heap --secure-heap-min
			--snapshot-blob --test-concurrency --test-coverage-branches --test-coverage-exclude
			--test-coverage-functions --test-coverage-include --test-coverage-lines --test-global-setup
			--test-isolation --test-name-pattern --test-random-seed --test-reporter
			--test-reporter-destination --test-rerun-failures --test-shard --test-skip-pattern
			--test-timeout --title --tls-cipher-list --tls-keylog --trace-event-categories
			--trace-event-file-pattern --trace-require-module --unhandled-rejections --use-largepages
			--v8-pool-size --vfs-load --watch-kill-signal --watch-path`, "", ""),
		"bun": language("-e -p --eval --print exec repl", `-d -F -l -r --aot-program-file --conditions
			--console-depth --cpu-prof-dir --cpu-prof-interval --cpu-prof-name --cron-period
			--cron-title --cwd --define --disable-warning --dns-result-order --drop --elide-lines
			--env-file --extension-order --feature --fetch-preconnect --filter --heap-prof-dir
			--heap-prof-interval --heap-prof-name --import --install --jsx-factory --jsx-fragment
			--jsx-import-source --jsx-runtime --loader --main-fields --max-http-header-size --port
			--preload --redirect-warnings --require --shell --title --tsconfig-override
			--unhandled-rejections --user-agent --watch-kill-signal`, "", ""),
		"deno": {
			code: []string{"eval"}, value: []string{"-L", "--log-level"},
			flags: []string{"-h", "-q", "-V", "--help", "--quiet", "--version"},
		},
		"ruby": language("-e", `-C -E -I -X -r --disable --enable --encoding --external-encoding
			--internal-encoding`, "FKTWix", ""),
		// -d:Mod and -d=Mod attach a module; a plain -d is followed by more options.
		"perl": language("-E -e", "-I -M -m", "CDFVix:=", ""),
		"php": language("-r -B -R -E --run --process-code --process-begin --process-end",
			"-F -S -c -d -t -z --define --php-ini --process-file", "", "f"),
	}
)

// inlineCode returns why args may make name run code from the command line, or "".
func inlineCode(name string, args []*syntax.Word) string {
	in, ok := interpreters[name]
	if !ok {
		return ""
	}
	value := false // the word is the previous option's value
	for _, arg := range args {
		w := scan(arg)
		if !w.single {
			return "an unquoted variable, substitution or pattern before the script may add " +
				"an option that runs code; quote it"
		}
		if value {
			value = false
			continue
		}
		// The first word that is not an option is the script; the rest is its own.
		if !strings.HasPrefix(w.text, "-") || w.text == "-" || w.text == "--" {
			if slices.Contains(in.code, w.text) {
				return runsCode(w.text)
			}
			return ""
		}
		option, takesNext, stop := in.option(w)
		switch {
		case option != "":
			return runsCode(option)
		case stop:
			return ""
		case in.flags != nil && !takesNext && !slices.Contains(in.flags, w.text) && !strings.Contains(w.text, "="):
			return fmt.Sprintf("cannot tell whether it runs code: option %q is not a known one", w.text)
		}
		value = takesNext
	}
	return ""
}

func runsCode(option string) string {
	return option + " runs code from the command line, which can print a secret; run a script file instead"
}

// option reads an option word: the code option it holds, whether the next word
// is its value, and whether the options end here.
func (in interpreter) option(w word) (code string, takesNext, stop bool) {
	if strings.HasPrefix(w.text, "--") {
		long, _, attached := strings.Cut(w.text, "=")
		if slices.Contains(in.code, long) {
			return long, false, false
		}
		return "", !attached && slices.Contains(in.value, long), false
	}
	for j := 1; j < len(w.text); j++ {
		short := "-" + w.text[j:j+1]
		switch {
		case slices.Contains(in.code, short):
			return short, false, false
		case strings.Contains(in.end, w.text[j:j+1]):
			return "", false, true
		case slices.Contains(in.value, short):
			return "", j == len(w.text)-1 && w.whole, false
		case strings.Contains(in.rest, w.text[j:j+1]):
			return "", false, false
		}
	}
	return "", false, false
}
