package spdx

import (
	"fmt"
	"sort"
	"strings"
)

// Expr is a parsed SPDX license expression. A leaf has an ID (and maybe a
// WITH exception); an inner node has Op "AND" or "OR" and two or more Args.
type Expr struct {
	Op   string
	ID   string
	With string
	Args []*Expr
}

// Known reports whether the leaf identifier is in the catalog.
func (e *Expr) Known() bool {
	_, ok := Lookup(e.ID)
	return ok
}

// String renders the expression with the minimum parentheses.
func (e *Expr) String() string {
	if e == nil {
		return ""
	}
	if e.Op == "" {
		if e.With != "" {
			return e.ID + " WITH " + e.With
		}
		return e.ID
	}
	parts := make([]string, len(e.Args))
	for i, a := range e.Args {
		s := a.String()
		if a.Op != "" && a.Op != e.Op {
			s = "(" + s + ")"
		}
		parts[i] = s
	}
	return strings.Join(parts, " "+e.Op+" ")
}

// IDs lists the distinct leaf identifiers, sorted.
func (e *Expr) IDs() []string {
	seen := map[string]bool{}
	var walk func(*Expr)
	walk = func(x *Expr) {
		if x.Op == "" {
			seen[x.ID] = true
			return
		}
		for _, a := range x.Args {
			walk(a)
		}
	}
	walk(e)
	out := make([]string, 0, len(seen))
	for id := range seen {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// Category is the effective category of the expression: OR picks the
// least restrictive known choice, AND the most restrictive part. A
// copyleft license WITH a linking exception counts as weak copyleft.
func (e *Expr) Category() Category {
	if e == nil {
		return Unknown
	}
	switch e.Op {
	case "OR":
		best := Unknown
		for _, a := range e.Args {
			if c := a.Category(); c.Rank() < best.Rank() {
				best = c
			}
		}
		return best
	case "AND":
		worst := Permissive
		for _, a := range e.Args {
			if c := a.Category(); c.Rank() > worst.Rank() {
				worst = c
			}
		}
		return worst
	}
	c := CategoryOf(e.ID)
	if e.With != "" && (c == StrongCopyleft || c == NetworkCopyleft) {
		return WeakCopyleft
	}
	return c
}

// Resolve reads a license field as people write it: an SPDX expression
// ("MIT OR Apache-2.0"), a single free-form name ("Apache 2.0") or a list
// separated by slashes or commas. Leaf names are normalized to current
// SPDX identifiers when they can be; unknown names are kept as written.
func Resolve(s string) (*Expr, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, fmt.Errorf("empty license")
	}
	if id, ok := Normalize(s); ok {
		return &Expr{ID: id}, nil
	}
	return ParseExpression(s)
}

// ParseExpression parses SPDX expression syntax: identifiers, AND, OR,
// WITH and parentheses. Operators are accepted in any case and "/" is read
// as OR, as some package metadata writes "MIT/Apache-2.0".
func ParseExpression(s string) (*Expr, error) {
	p := &parser{toks: tokenize(s)}
	if len(p.toks) == 0 {
		return nil, fmt.Errorf("empty license expression")
	}
	e, err := p.or()
	if err != nil {
		return nil, err
	}
	if p.pos < len(p.toks) {
		return nil, fmt.Errorf("unexpected %q in license expression %q", p.toks[p.pos], s)
	}
	return e, nil
}

func tokenize(s string) []string {
	var toks []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			toks = append(toks, cur.String())
			cur.Reset()
		}
	}
	for _, r := range s {
		switch r {
		case '(', ')':
			flush()
			toks = append(toks, string(r))
		case '/', ',', ';':
			flush()
			toks = append(toks, "OR")
		case ' ', '\t', '\n', '\r':
			flush()
		default:
			cur.WriteRune(r)
		}
	}
	flush()
	return toks
}

type parser struct {
	toks []string
	pos  int
}

func (p *parser) peek() string {
	if p.pos < len(p.toks) {
		return p.toks[p.pos]
	}
	return ""
}

func (p *parser) or() (*Expr, error) {
	return p.binary("OR", p.and)
}

func (p *parser) and() (*Expr, error) {
	return p.binary("AND", p.atom)
}

func (p *parser) binary(op string, next func() (*Expr, error)) (*Expr, error) {
	first, err := next()
	if err != nil {
		return nil, err
	}
	args := []*Expr{first}
	for strings.EqualFold(p.peek(), op) {
		p.pos++
		e, err := next()
		if err != nil {
			return nil, err
		}
		if e.Op == op {
			args = append(args, e.Args...)
		} else {
			args = append(args, e)
		}
	}
	if len(args) == 1 {
		return first, nil
	}
	return &Expr{Op: op, Args: args}, nil
}

func (p *parser) atom() (*Expr, error) {
	t := p.peek()
	switch {
	case t == "":
		return nil, fmt.Errorf("license expression ends early")
	case t == "(":
		p.pos++
		e, err := p.or()
		if err != nil {
			return nil, err
		}
		if p.peek() != ")" {
			return nil, fmt.Errorf("missing ) in license expression")
		}
		p.pos++
		return e, nil
	case t == ")" || isOp(t):
		return nil, fmt.Errorf("unexpected %q in license expression", t)
	}
	p.pos++
	leaf := &Expr{ID: t}
	if id, ok := Normalize(t); ok {
		leaf.ID = id
	}
	if strings.EqualFold(p.peek(), "WITH") {
		p.pos++
		w := p.peek()
		if w == "" || w == "(" || w == ")" || isOp(w) {
			return nil, fmt.Errorf("WITH needs an exception identifier")
		}
		p.pos++
		leaf.With = w
	}
	return leaf, nil
}

func isOp(t string) bool {
	return strings.EqualFold(t, "AND") || strings.EqualFold(t, "OR") || strings.EqualFold(t, "WITH")
}
