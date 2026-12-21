package sigma

import "strings"

// maxDepth bounds the nesting of a condition, so a crafted rule cannot exhaust the stack.
const maxDepth = 64

type condParser struct {
	toks  []string
	pos   int
	depth int
	names []string
	sels  map[string]node
}

// parseCondition reads the grammar not > and > or, with parentheses, "1 of" and "all of" over a name, a pattern with
// * or "them". Every failure is ReasonCondition.
func parseCondition(s string, names []string, sels map[string]node) (node, string) {
	p := &condParser{toks: condTokens(s), names: names, sels: sels}
	n, ok := p.or()
	if !ok || p.pos != len(p.toks) {
		return nil, ReasonCondition
	}
	return n, ""
}

func condTokens(s string) []string {
	var toks []string
	start := -1
	for i := 0; i <= len(s); i++ {
		if i < len(s) && s[i] != '(' && s[i] != ')' && s[i] != ' ' && s[i] != '\t' && s[i] != '\n' && s[i] != '\r' {
			if start < 0 {
				start = i
			}
			continue
		}
		if start >= 0 {
			toks = append(toks, s[start:i])
			start = -1
		}
		if i < len(s) && (s[i] == '(' || s[i] == ')') {
			toks = append(toks, s[i:i+1])
		}
	}
	return toks
}

func (p *condParser) peek() string {
	if p.pos < len(p.toks) {
		return p.toks[p.pos]
	}
	return ""
}

func (p *condParser) next() string {
	t := p.peek()
	p.pos++
	return t
}

func (p *condParser) or() (node, bool) {
	return p.list("or", p.and, func(ns []node) node { return orNode(ns) })
}

func (p *condParser) and() (node, bool) {
	return p.list("and", p.not, func(ns []node) node { return andNode(ns) })
}

func (p *condParser) list(op string, sub func() (node, bool), join func([]node) node) (node, bool) {
	n, ok := sub()
	if !ok {
		return nil, false
	}
	ns := []node{n}
	for p.peek() == op {
		p.pos++
		n, ok := sub()
		if !ok {
			return nil, false
		}
		ns = append(ns, n)
	}
	if len(ns) == 1 {
		return ns[0], true
	}
	return join(ns), true
}

func (p *condParser) not() (node, bool) {
	p.depth++
	defer func() { p.depth-- }()
	if p.depth > maxDepth {
		return nil, false
	}
	switch t := p.next(); t {
	case "not":
		n, ok := p.not()
		return notNode{n}, ok
	case "(":
		n, ok := p.or()
		if !ok || p.next() != ")" {
			return nil, false
		}
		return n, true
	case "1", "all":
		if p.next() != "of" {
			return nil, false
		}
		return p.quantifier(t == "all", p.next())
	default:
		n, ok := p.sels[t]
		return n, ok && !strings.Contains(t, "*")
	}
}

func (p *condParser) quantifier(all bool, target string) (node, bool) {
	var ns []node
	for _, name := range p.names {
		var hit bool
		if target == "them" {
			hit = !strings.HasPrefix(name, "_")
		} else {
			hit = glob(globTokens(target), name)
		}
		if hit {
			ns = append(ns, p.sels[name])
		}
	}
	switch {
	case len(ns) == 0:
		return nil, false
	case len(ns) == 1:
		return ns[0], true
	case all:
		return andNode(ns), true
	}
	return orNode(ns), true
}
