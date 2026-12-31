package executor

import (
	"crypto/rand"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"mvdan.cc/sh/v3/syntax"

	"github.com/eliminyro/secretctl/internal/template"
)

// script is a parsed command whose references are quoted parts, holding markers for the leak
// guard and then values. Values enter the AST only this way, so the shell parser never reads them.
type script struct {
	prog    *syntax.File
	refs    []template.Ref // distinct references, in source order
	slots   []slot
	markers []string          // the word standing for each reference while parsing
	restore *strings.Replacer // markers back to references
}

type slot struct {
	node *syntax.SglQuoted
	ref  int // index into script.refs
}

func (s *script) used(ref int) bool {
	return slices.ContainsFunc(s.slots, func(sl slot) bool { return sl.ref == ref })
}

func (s *script) fill(values []string) {
	for _, sl := range s.slots {
		sl.node.Value = values[sl.ref]
	}
}

type placer struct {
	script   *script
	markerRe *regexp.Regexp
	err      error
}

var declNameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)

// parseScript parses command with a marker word in place of each reference and
// cuts the markers out of the words that may hold one. A marker left in the tree
// is an error.
func parseScript(command string) (*script, error) {
	prefix := ""
	for prefix == "" || strings.Contains(command, prefix) {
		var b [8]byte
		_, _ = rand.Read(b[:]) // never fails
		prefix = fmt.Sprintf("sctl%x", b)
	}

	s := &script{}
	var restore []string
	marked, err := template.Resolve(command, func(ref template.Ref) (string, error) {
		i := slices.IndexFunc(s.refs, func(r template.Ref) bool { return r.Raw == ref.Raw })
		if i < 0 {
			i = len(s.refs)
			s.refs = append(s.refs, ref)
			s.markers = append(s.markers, prefix+"q"+strconv.Itoa(i)+"q")
			restore = append(restore, s.markers[i], ref.Raw)
		}
		return s.markers[i], nil
	})
	if err != nil {
		return nil, err
	}
	s.restore = strings.NewReplacer(restore...)

	s.prog, err = syntax.NewParser().Parse(strings.NewReader(marked), "secretctl-exec")
	if err != nil {
		return nil, errors.New(s.restore.Replace(err.Error()))
	}

	p := &placer{script: s, markerRe: regexp.MustCompile(prefix + `q([0-9]+)q`)}
	syntax.Walk(s.prog, p.visit)
	if p.err != nil {
		return nil, errors.New(s.restore.Replace(p.err.Error()))
	}

	// The tree holds no comments, so a marker it still prints stands elsewhere.
	left, err := p.leftover(s.prog)
	if err != nil {
		return nil, fmt.Errorf("printing command: %w", err)
	}
	if left != "" {
		raw := s.restore.Replace(left)
		return nil, fmt.Errorf("%s cannot stand there: a reference may stand in a command's arguments, "+
			"an assignment's value, a heredoc or here-string, or a for … in list; "+
			`otherwise put it in a variable first (NAME=%s, then use "$NAME")`, raw, raw)
	}
	return s, nil
}

// leftover returns the first marker in the printed form of node.
func (p *placer) leftover(node syntax.Node) (string, error) {
	var printed strings.Builder
	if err := syntax.NewPrinter().Print(&printed, node); err != nil {
		return "", err
	}
	return p.markerRe.FindString(printed.String()), nil
}

// visit fills the words that may hold a reference. Everything else is left alone.
func (p *placer) visit(n syntax.Node) bool {
	switch n := n.(type) {
	case *syntax.CallExpr:
		if len(n.Args) == 0 {
			break
		}
		// Args[0] names the program, which takes no reference.
		if m := p.directMarker(n.Args[0].Parts); m != "" {
			p.err = fmt.Errorf("%s cannot stand there: a reference cannot be the command name", m)
		}
		for _, w := range n.Args[1:] {
			p.fillSplit(w)
		}
	case *syntax.WordIter:
		for _, w := range n.Items {
			p.fillSplit(w)
		}
	case *syntax.DeclClause:
		return p.checkDecl(n)
	case *syntax.Assign:
		if n.Name == nil {
			break
		}
		if n.Value != nil {
			p.fill(n.Value)
		}
		if n.Array != nil {
			for _, el := range n.Array.Elems {
				if el.Value != nil {
					p.fillSplit(el.Value)
				}
			}
		}
	case *syntax.Redirect:
		switch {
		case n.Hdoc != nil:
			n.Hdoc.Parts = p.parts(n.Hdoc.Parts, n.Op == syntax.DashHdoc)
		case n.Op == syntax.WordHdoc:
			p.fill(n.Word)
		}
	}
	return true
}

func (p *placer) fill(w *syntax.Word) {
	w.Parts = p.parts(w.Parts, false)
}

// fillSplit fills a word the interpreter brace-expands and matches against file
// names. Brace expansion shares slices between its results, which garbles a word
// cut into parts; file matching panics on some values.
func (p *placer) fillSplit(w *syntax.Word) {
	split := *w
	braces := syntax.SplitBraces(&split) &&
		(slices.ContainsFunc(split.Parts, isBraceExp) || litText(split.Parts) != litText(w.Parts))
	pattern := isFilePattern(w.Parts)
	before := len(p.script.slots)
	p.fill(w)
	if len(p.script.slots) == before {
		return
	}
	raw := p.script.refs[p.script.slots[before].ref].Raw
	switch {
	case braces:
		p.err = fmt.Errorf("%s cannot stand in a word with brace expansion: quote the braces or write the words out", raw)
	case pattern:
		p.err = fmt.Errorf("%s cannot stand in a word with an unquoted *, ? or [ (a file pattern): quote the word, a backslash is not enough", raw)
	}
}

func isBraceExp(part syntax.WordPart) bool {
	_, ok := part.(*syntax.BraceExp)
	return ok
}

// litText joins the unquoted literals, which brace splitting may rewrite.
func litText(parts []syntax.WordPart) string {
	var b strings.Builder
	for _, part := range parts {
		if lit, ok := part.(*syntax.Lit); ok {
			b.WriteString(lit.Value)
		}
	}
	return b.String()
}

func isFilePattern(parts []syntax.WordPart) bool {
	for _, part := range parts {
		switch part := part.(type) {
		case *syntax.ExtGlob:
			return true
		case *syntax.Lit:
			// The interpreter drops backslashes before matching, so an escaped one counts.
			if strings.ContainsAny(part.Value, "*?[") {
				return true
			}
		}
	}
	return false
}

// directMarker returns the first marker in the word itself, not in commands
// nested in it.
func (p *placer) directMarker(parts []syntax.WordPart) string {
	for _, part := range parts {
		var m string
		switch part := part.(type) {
		case *syntax.Lit:
			m = p.markerRe.FindString(part.Value)
		case *syntax.SglQuoted:
			m = p.markerRe.FindString(part.Value)
		case *syntax.DblQuoted:
			m = p.directMarker(part.Parts)
		case *syntax.ParamExp:
			if part.Short && part.Param != nil {
				m = p.markerRe.FindString(part.Param.Value)
			}
		}
		if m != "" {
			return m
		}
	}
	return ""
}

// parts returns parts with each marker replaced by a slot. dash marks the body
// of a <<- heredoc.
func (p *placer) parts(parts []syntax.WordPart, dash bool) []syntax.WordPart {
	var out []syntax.WordPart
	for _, part := range parts {
		switch part := part.(type) {
		case *syntax.Lit:
			if dash || p.markerRe.MatchString(part.Value) {
				out = p.cutLit(out, part.Value, dash)
				continue
			}
		case *syntax.SglQuoted:
			if p.markerRe.MatchString(part.Value) {
				out = p.cut(out, part.Value, func(out []syntax.WordPart, text string) []syntax.WordPart {
					return append(out, &syntax.SglQuoted{Dollar: part.Dollar, Value: text})
				})
				continue
			}
		case *syntax.DblQuoted:
			part.Parts = p.parts(part.Parts, false)
		case *syntax.ParamExp:
			// "$HOME{{…}}" reads as one variable name once the marker is in.
			if part.Short && part.Param != nil {
				if loc := p.markerRe.FindStringIndex(part.Param.Value); loc != nil && loc[0] > 0 {
					rest := part.Param.Value[loc[0]:]
					part.Param.Value = part.Param.Value[:loc[0]]
					out = p.cutLit(append(out, part), rest, dash)
					continue
				}
			}
		}
		out = append(out, part)
	}
	return out
}

// endsInQuoted reports whether a value was just placed: a heredoc body has no
// quoted parts of its own.
func endsInQuoted(parts []syntax.WordPart) bool {
	if len(parts) == 0 {
		return false
	}
	_, ok := parts[len(parts)-1].(*syntax.SglQuoted)
	return ok
}

func (p *placer) cutLit(out []syntax.WordPart, text string, dash bool) []syntax.WordPart {
	return p.cut(out, text, func(out []syntax.WordPart, text string) []syntax.WordPart {
		// <<- strips tabs at the start of each literal; keep those that follow a value.
		if rest := strings.TrimLeft(text, "\t"); dash && rest != text && endsInQuoted(out) {
			out = append(out, &syntax.SglQuoted{Value: text[:len(text)-len(rest)]})
			text = rest
		}
		return append(out, &syntax.Lit{Value: text})
	})
}

// cut splits text at its markers, adding the pieces between them with keep.
func (p *placer) cut(out []syntax.WordPart, text string,
	keep func([]syntax.WordPart, string) []syntax.WordPart,
) []syntax.WordPart {
	last := 0
	for _, m := range p.markerRe.FindAllStringSubmatchIndex(text, -1) {
		if m[0] > last {
			out = keep(out, text[last:m[0]])
		}
		ref, _ := strconv.Atoi(text[m[2]:m[3]])
		node := &syntax.SglQuoted{}
		p.script.slots = append(p.script.slots, slot{node: node, ref: ref})
		out = append(out, node)
		last = m[1]
	}
	if last < len(text) {
		out = keep(out, text[last:])
	}
	return out
}

// checkDecl reports whether the walk may fill a declaration's values. It may not
// where the declaration may make namerefs, as a value would name a variable.
func (p *placer) checkDecl(decl *syntax.DeclClause) bool {
	nameref := decl.Variant.Value == "nameref"
	for _, as := range decl.Args {
		if as.Name != nil || as.Value == nil {
			continue
		}
		text, whole := leadingText(as.Value.Parts)
		switch {
		case text == "", strings.HasPrefix(text, "{"):
			nameref = true // an expansion that may be -n
		case text[0] == '-' || text[0] == '+':
			nameref = nameref || !whole || strings.Contains(text, "n")
		case declNameRe.MatchString(text):
			if m := p.markerRe.FindString(text); m != "" {
				p.err = fmt.Errorf("%s cannot stand there: write %s NAME=%s, without quotes around the name",
					m, decl.Variant.Value, m)
			}
		}
	}
	if !nameref {
		return true
	}
	// A print failure is caught again by the check of the whole tree.
	if m, err := p.leftover(decl); err == nil && m != "" {
		p.err = fmt.Errorf("%s cannot stand there: with -n, or an option that may be -n, "+
			"%s takes a variable name, not a value", m, decl.Variant.Value)
	}
	return false
}

// leadingText returns the literal text a word starts with, and whether that is
// the whole word.
func leadingText(parts []syntax.WordPart) (string, bool) {
	var b strings.Builder
	for _, part := range parts {
		switch part := part.(type) {
		case *syntax.Lit:
			b.WriteString(strings.ReplaceAll(part.Value, `\`, ""))
		case *syntax.SglQuoted:
			if part.Dollar {
				return b.String(), false
			}
			b.WriteString(part.Value)
		case *syntax.DblQuoted:
			text, whole := leadingText(part.Parts)
			b.WriteString(text)
			if !whole {
				return b.String(), false
			}
		default:
			return b.String(), false
		}
	}
	return b.String(), true
}
