package sanitize

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"golang.org/x/net/html"
)

// ddminSlice shrinks a slice while pred(candidate) remains true (i.e. failing).
func ddminSlice[T any](items []T, pred func([]T) bool) []T {
	cur := slices.Clone(items)
	n := 2
	for len(cur) > 0 {
		chunkSize := (len(cur) + n - 1) / n
		reduced := false
		for i := 0; i < len(cur); i += chunkSize {
			end := min(i+chunkSize, len(cur))
			cand := make([]T, 0, len(cur)-(end-i))
			cand = append(cand, cur[:i]...)
			cand = append(cand, cur[end:]...)
			if pred(cand) {
				cur = cand
				n = max(n-1, 2)
				reduced = true
				break
			}
		}
		if !reduced {
			if n >= len(cur) {
				break
			}
			n = min(n*2, len(cur))
		}
	}
	return cur
}

func checkDOMRepInv(root *html.Node, detached []*html.Node) error {
	var check func(n *html.Node, parent *html.Node) error
	check = func(n *html.Node, parent *html.Node) error {
		if n.Parent != parent {
			return fmt.Errorf("node %q: Parent=%p, want %p", n.Data, n.Parent, parent)
		}
		var prev *html.Node
		count := 0
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			count++
			if count > 10000 {
				return fmt.Errorf("node %q: cycle in sibling list", n.Data)
			}
			if c.PrevSibling != prev {
				return fmt.Errorf("child %q of %q: PrevSibling=%p, want %p", c.Data, n.Data, c.PrevSibling, prev)
			}
			if err := check(c, n); err != nil {
				return err
			}
			prev = c
		}
		if n.LastChild != prev {
			return fmt.Errorf("node %q: LastChild=%p, want %p", n.Data, n.LastChild, prev)
		}
		return nil
	}
	if err := check(root, nil); err != nil {
		return err
	}
	for _, d := range detached {
		if d.Parent != nil || d.PrevSibling != nil || d.NextSibling != nil || d.FirstChild != nil || d.LastChild != nil {
			return fmt.Errorf("detached node %q not zeroed: P=%p Prev=%p Next=%p FC=%p LC=%p",
				d.Data, d.Parent, d.PrevSibling, d.NextSibling, d.FirstChild, d.LastChild)
		}
	}
	return nil
}

type synthNode struct {
	id       int
	typ      html.NodeType
	data     string
	remove   bool
	children []*synthNode
}

func buildHTMLTree(s *synthNode) (*html.Node, []*html.Node) {
	n := &html.Node{Type: s.typ, Data: s.data}
	var toRemove []*html.Node
	if s.remove {
		toRemove = append(toRemove, n)
	}
	for _, ch := range s.children {
		cn, sub := buildHTMLTree(ch)
		n.AppendChild(cn)
		toRemove = append(toRemove, sub...)
	}
	return n, toRemove
}

// refRemoveNodes is an independent reference model that constructs a fresh tree
// by splicing out any node marked remove.
func refRemoveNodes(s *synthNode) *html.Node {
	root := &html.Node{Type: s.typ, Data: s.data}
	var appendFiltered func(dst *html.Node, src *synthNode)
	appendFiltered = func(dst *html.Node, src *synthNode) {
		if src.remove {
			for _, ch := range src.children {
				appendFiltered(dst, ch)
			}
			return
		}
		cp := &html.Node{Type: src.typ, Data: src.data}
		dst.AppendChild(cp)
		for _, ch := range src.children {
			appendFiltered(cp, ch)
		}
	}
	for _, ch := range s.children {
		appendFiltered(root, ch)
	}
	return root
}

func genSynthTree(rng *rand.Rand, nextID *int, depth, maxDepth int, allowRemove bool) *synthNode {
	*nextID++
	id := *nextID
	nodeType := html.ElementNode
	data := []string{"div", "span", "b", "i", "p", "em"}[rng.IntN(6)]
	if depth > 0 {
		switch rng.IntN(5) {
		case 0:
			nodeType = html.TextNode
			data = fmt.Sprintf("t%d", id)
		case 1:
			nodeType = html.CommentNode
			data = fmt.Sprintf("c%d", id)
		}
	}
	s := &synthNode{
		id:     id,
		typ:    nodeType,
		data:   data,
		remove: allowRemove && rng.IntN(2) == 0,
	}
	if nodeType == html.ElementNode && depth < maxDepth {
		nChildren := rng.IntN(5)
		for range nChildren {
			s.children = append(s.children, genSynthTree(rng, nextID, depth+1, maxDepth, true))
		}
	}
	return s
}

func renderChildren(t *testing.T, n *html.Node) string {
	t.Helper()
	var sb strings.Builder
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		if err := html.Render(&sb, c); err != nil {
			t.Fatalf("html.Render failed: %v", err)
		}
	}
	return sb.String()
}

func TestProp_RemoveNodeRefinement(t *testing.T) {
	t.Parallel()
	rng := rand.New(rand.NewPCG(0x51a7e1, 0x20261230))
	for trial := range 600 {
		nextID := 0
		maxDepth := 1 + rng.IntN(4)
		spec := genSynthTree(rng, &nextID, 0, maxDepth, false)
		spec.typ = html.DocumentNode
		spec.data = ""

		root, toRemove := buildHTMLTree(spec)
		// Test both pre-order, reverse, and shuffled removal orders.
		switch trial % 3 {
		case 1:
			slices.Reverse(toRemove)
		case 2:
			rng.Shuffle(len(toRemove), func(i, j int) {
				toRemove[i], toRemove[j] = toRemove[j], toRemove[i]
			})
		}

		for _, r := range toRemove {
			if err := removeNode(r); err != nil {
				t.Fatalf("trial %d: removeNode failed: %v", trial, err)
			}
		}
		if err := checkDOMRepInv(root, toRemove); err != nil {
			t.Fatalf("trial %d: RepInv violated: %v", trial, err)
		}

		wantRoot := refRemoveNodes(spec)
		gotHTML := renderChildren(t, root)
		wantHTML := renderChildren(t, wantRoot)
		if gotHTML != wantHTML {
			t.Fatalf("trial %d: removeNode mismatch:\ngot:  %q\nwant: %q", trial, gotHTML, wantHTML)
		}
	}
}

var blockedCSSProps = []string{
	"behavior", "-ms-behavior", "-moz-binding", "binding", "-o-link", "-o-link-source",
}

var blockedCSSConstructs = []string{
	"url(", "image-set(", "-webkit-image-set(", "image(", "src(", "attr(",
	"element(", "-moz-element(", "expression(", "javascript:", "vbscript:",
	"data:", "@import",
}

func checkStyleTokenPostconditions(tok StyleToken) error {
	if !isCSSIdent(tok.Property) {
		return fmt.Errorf("property %q is not a CSS ident", tok.Property)
	}
	if strings.ToLower(tok.Property) != tok.Property {
		return fmt.Errorf("property %q is not lowercase", tok.Property)
	}
	if trimCSSSpace(tok.Property) != tok.Property {
		return fmt.Errorf("property %q is not trimmed", tok.Property)
	}
	if trimCSSSpace(tok.Expression) != tok.Expression {
		return fmt.Errorf("expression %q is not trimmed", tok.Expression)
	}
	if tok.Expression == "" {
		return fmt.Errorf("expression is empty for property %q", tok.Property)
	}
	if strings.ContainsAny(tok.Expression, ";!\\{}@\x7f") {
		return fmt.Errorf("expression %q contains forbidden delimiter/char", tok.Expression)
	}
	if strings.Contains(tok.Expression, "/*") || strings.Contains(tok.Expression, "*/") {
		return fmt.Errorf("expression %q contains comment marker", tok.Expression)
	}
	for i := 0; i < len(tok.Expression); i++ {
		b := tok.Expression[i]
		if b < 0x20 && !isCSSSpace(b) {
			return fmt.Errorf("expression %q contains control byte 0x%02x", tok.Expression, b)
		}
	}
	return nil
}

func checkStyleString(t *testing.T, label, s string) {
	t.Helper()
	got1 := slices.Collect(tokenizeStyleAttr(s))
	var hooked []StyleToken
	for tok := range tokenizeStyleAttrWithHook(s, func(string) {}) {
		hooked = append(hooked, tok)
	}
	if !slices.Equal(got1, hooked) {
		t.Fatalf("[%s] hook observational mismatch for %q: %v != %v", label, s, got1, hooked)
	}
	for _, tok := range got1 {
		if err := checkStyleTokenPostconditions(tok); err != nil {
			t.Fatalf("[%s] postcondition failed for %q: %v (tok=%+v)", label, s, err, tok)
		}
	}
	ser1 := serializeStyle(slices.Values(got1))
	got2 := slices.Collect(tokenizeStyleAttr(ser1))
	if !slices.Equal(got1, got2) {
		t.Fatalf("[%s] token roundtrip mismatch for %q:\nser1: %q\ngot1: %+v\ngot2: %+v", label, s, ser1, got1, got2)
	}

	// Safety check with allow-all StyleFilter.
	attrs := []html.Attribute{{Key: "style", Val: s}}
	sanitizeStyleAttr("div", &attrs, func(TagName, StyleToken) bool { return true }, nil)
	if len(attrs) > 1 {
		t.Fatalf("[%s] expected at most 1 style attr, got %d", label, len(attrs))
	}
	if len(attrs) == 1 {
		if attrs[0].Val == "" {
			t.Fatalf("[%s] empty style attribute was not deleted for %q", label, s)
		}
		toks := slices.Collect(tokenizeStyleAttr(attrs[0].Val))
		for _, tok := range toks {
			if slices.Contains(blockedCSSProps, tok.Property) {
				t.Fatalf("[%s] blocked CSS property %q survived for %q -> %q", label, tok.Property, s, attrs[0].Val)
			}
			low := strings.ToLower(tok.Expression)
			for _, bad := range blockedCSSConstructs {
				if strings.Contains(low, bad) {
					t.Fatalf("[%s] blocked CSS construct %q survived for %q -> %q", label, bad, s, attrs[0].Val)
				}
			}
		}
	}
}

func TestProp_StyleTokenizerRoundtripAndSafety(t *testing.T) {
	t.Parallel()

	// Tier-1 deterministic edge matrix covering cutoffs around maxCSSNestingDepth=32,
	// blocked properties/constructs, comments, escapes, quotes, controls, and delimiters.
	edgeCases := []string{
		"",
		";;;",
		"   \t\n\r\f  ",
		"color: red",
		"COLOR: red !IMPORTANT",
		"color: red !important; font-size: 12px",
		"color: red !notimportant; font-size: 12px",
		"color: red !important !important",
		"color: ; font-size: 12px",
		"badprop: 1; color: blue",
		"123: red; color: blue",
		"foo bar: red; color: blue",
		"a: b: c",
		`font-family: "a", 'b'`,
		`font-family: "a;b"; color: red`,
		`font-family: "a!b"; color: red`,
		"font-family: \"a\nb\"; color: red",
		`font-family: "unclosed`,
		`font-family: 'unclosed`,
		`width: calc(10px + 20px)`,
		`width: (a;b); color: red`,
		`width: (a!b); color: red`,
		`grid: [a;b]; color: red`,
		`grid: [a!b]; color: red`,
		`grid: ([)]; color: red`,
		`grid: [(]); color: red`,
		`grid: a]; color: red`,
		`grid: a); color: red`,
		`/*c*/ color: red`,
		`color: /*c*/ red`,
		`color: red */ ; font-size: 12px`,
		`color: \72ed; font-size: 12px`,
		`{ color: red }; font-size: 12px`,
		`} color: red`,
		`@import "x.css"; color: red`,
		"color: red\x00; font-size: 12px",
		"color: red\x7f; font-size: 12px",
		"color: red\x0b; font-size: 12px",
		"color: red\x1f; font-size: 12px",
	}
	// Nesting depth cutoffs: 31, 32, 33 for '(' and '[' and mixed.
	for _, d := range []int{31, 32, 33} {
		edgeCases = append(edgeCases,
			"width: "+strings.Repeat("(", d)+"1px"+strings.Repeat(")", d),
			"grid: "+strings.Repeat("[", d)+"a"+strings.Repeat("]", d),
		)
	}
	// All blocked properties (normal and uppercase).
	for _, p := range blockedCSSProps {
		edgeCases = append(edgeCases, p+": x", strings.ToUpper(p)+": x", "color: red; "+p+": x; font-size: 12px")
	}
	// All blocked constructs (normal and uppercase).
	for _, c := range blockedCSSConstructs {
		edgeCases = append(edgeCases, "background: "+c+"x)", "background: "+strings.ToUpper(c)+"x)", "color: red; background: "+c+"x); font-size: 12px")
	}
	// All ASCII control bytes 0x00..0x1f and 0x7f.
	for b := 0; b <= 0x1f; b++ {
		edgeCases = append(edgeCases, "color: red"+string(byte(b))+"blue; font-size: 12px")
	}

	for i, s := range edgeCases {
		checkStyleString(t, fmt.Sprintf("edge[%d]", i), s)
	}

	// Verify duplicate style attribute first-wins semantics.
	dupAttrs := []html.Attribute{
		{Key: "style", Val: "position: fixed"},
		{Key: "style", Val: "color: red"},
	}
	sanitizeStyleAttr("div", &dupAttrs, func(_ TagName, tok StyleToken) bool { return tok.Property == "color" }, nil)
	if len(dupAttrs) != 0 {
		t.Fatalf("duplicate style attr: expected drop (first-wins), got %+v", dupAttrs)
	}
	dupAttrs2 := []html.Attribute{
		{Key: "style", Val: "color: blue"},
		{Key: "style", Val: "color: red"},
	}
	sanitizeStyleAttr("div", &dupAttrs2, func(_ TagName, tok StyleToken) bool { return tok.Property == "color" }, nil)
	if len(dupAttrs2) != 1 || dupAttrs2[0].Val != "color: blue" {
		t.Fatalf("duplicate style attr: expected color: blue, got %+v", dupAttrs2)
	}

	// Tier-2 structured + raw-wire CSS generator.
	rng := rand.New(rand.NewPCG(0xc5512345, 0x9e3779b9))
	props := []string{"color", "COLOR", "font-size", "background", "grid-template-columns", "behavior", "-moz-binding", "bad prop", "123", "-x", "_y", ""}
	vals := []string{
		"red", "#fff", "12px", `"Fira Code"`, `'abc'`, "calc(1px + 2px)", "[main] 1fr",
		"url(x)", "URL(x)", "expression(1)", "javascript:alert(1)", "data:text/html,x",
		"image-set(x)", "-webkit-image-set(x)", "attr(id)", "element(#a)", "-moz-element(#a)",
		"/*x*/", "*/", "\\75rl(x)", "{a}", "@import", "", "a:b", "a!b", "a;b",
		strings.Repeat("(", 32) + "1" + strings.Repeat(")", 32),
		strings.Repeat("(", 33) + "1" + strings.Repeat(")", 33),
		"([)]", "(", ")", "[", "]", "\"", "'", "\x00", "\x7f",
	}
	seps := []string{" ", "\t", "\n", "\r", "\f", "", "   "}
	bangs := []string{"", " !important", " !IMPORTANT", " !ImPoRtAnT", " !foo", " !"}

	for trial := range 2000 {
		var sb strings.Builder
		nDecls := rng.IntN(5)
		if rng.IntN(4) == 0 {
			// Raw-wire token soup.
			rawAlpha := "abAB01:;/!*\\{}()[]\"'@ \t\n\r\f\x00\x7f-_"
			n := rng.IntN(40)
			for range n {
				sb.WriteByte(rawAlpha[rng.IntN(len(rawAlpha))])
			}
		} else {
			for d := range nDecls {
				if d > 0 {
					sb.WriteByte(';')
				}
				sb.WriteString(seps[rng.IntN(len(seps))])
				sb.WriteString(props[rng.IntN(len(props))])
				if rng.IntN(8) != 0 {
					sb.WriteString(seps[rng.IntN(len(seps))])
					sb.WriteByte(':')
				}
				sb.WriteString(seps[rng.IntN(len(seps))])
				sb.WriteString(vals[rng.IntN(len(vals))])
				sb.WriteString(bangs[rng.IntN(len(bangs))])
				sb.WriteString(seps[rng.IntN(len(seps))])
			}
		}
		checkStyleString(t, fmt.Sprintf("rand[%d]", trial), sb.String())
	}
}
