package sanitize_test

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"slices"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"

	"github.com/empijei/go-html-sanitizer/match"
	"github.com/empijei/go-html-sanitizer/match/attr"
	"github.com/empijei/go-html-sanitizer/match/uriattrs"
	"github.com/empijei/go-html-sanitizer/policies"
	"github.com/empijei/go-html-sanitizer/sanitize"
	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

func ddminString(s string, pred func(string) bool) string {
	// First try line/tag-like chunking by runes.
	runes := []rune(s)
	n := 2
	for len(runes) > 1 {
		chunkSize := (len(runes) + n - 1) / n
		reduced := false
		for i := 0; i < len(runes); i += chunkSize {
			end := min(i+chunkSize, len(runes))
			cand := string(append(slices.Clone(runes[:i]), runes[end:]...))
			if pred(cand) {
				runes = []rune(cand)
				n = max(n-1, 2)
				reduced = true
				break
			}
		}
		if !reduced {
			if n >= len(runes) {
				break
			}
			n = min(n*2, len(runes))
		}
	}
	return string(runes)
}

var refBodyContext = &html.Node{
	Type:     html.ElementNode,
	DataAtom: atom.Body,
	Data:     "body",
}

func refAttrKey(a html.Attribute) string {
	if a.Namespace != "" {
		return a.Namespace + ":" + a.Key
	}
	return a.Key
}

func refIsLiteralChild(tag string) bool {
	switch tag {
	case "iframe", "noembed", "noframes", "noscript", "plaintext", "script", "style", "xmp":
		return true
	}
	return false
}

// refSanitize is a brute-force recursive reference sanitizer derived from the
// black-box PolicyBuilder contract. It builds a brand-new DOM slice instead of
// mutating pointers or using arenas/pools/small-slice fast paths.
func refSanitize(b *sanitize.PolicyBuilder, in string) (string, bool) {
	if in == "" {
		return "", true
	}
	nodes, err := html.ParseFragment(strings.NewReader(in), refBodyContext)
	if err != nil {
		return "", false
	}
	maxDepth := b.MaxDepth
	if maxDepth <= 0 {
		maxDepth = sanitize.DefaultMaxDepth
	}
	var uris sanitize.URIs = b.URIs
	if uris == nil {
		uris = refBlockAllURIs{}
	}

	var transform func(n *html.Node, depth int) ([]*html.Node, bool)
	transform = func(n *html.Node, depth int) ([]*html.Node, bool) {
		if n.Type == html.TextNode {
			return []*html.Node{{Type: html.TextNode, Data: n.Data}}, true
		}
		if depth > maxDepth {
			return nil, false
		}
		if n.Type != html.ElementNode {
			// Still traverse non-element children for depth check (per sanitizeDOM).
			for c := n.FirstChild; c != nil; c = c.NextSibling {
				if c.Type == html.TextNode {
					continue
				}
				if _, ok := transform(c, depth+1); !ok {
					return nil, false
				}
			}
			return nil, true
		}

		tag := n.Data
		if rep, removed := b.Remove[tag]; removed {
			return []*html.Node{{Type: html.TextNode, Data: rep}}, true
		}
		if n.Namespace != "" {
			return []*html.Node{{Type: html.TextNode, Data: ""}}, true
		}
		allowAttrs, allowed := b.Allow[tag]
		if !allowed || tag == "plaintext" {
			var out []*html.Node
			for c := n.FirstChild; c != nil; c = c.NextSibling {
				ch, ok := transform(c, depth+1)
				if !ok {
					return nil, false
				}
				out = append(out, ch...)
			}
			return out, true
		}

		// Step 1: dedupe first-wins when len(attrs) > 1.
		attrs := slices.Clone(n.Attr)
		if len(attrs) > 1 {
			seen := make(map[string]bool, len(attrs))
			var deduped []html.Attribute
			for _, a := range attrs {
				k := refAttrKey(a)
				if !seen[k] {
					seen[k] = true
					deduped = append(deduped, a)
				}
			}
			attrs = deduped
		}

		// Step 2: apply modifiers (AllTags then tag-specific).
		for _, m := range b.ModifyAttributes[sanitize.AllTags] {
			if m != nil {
				m(tag, &attrs)
			}
		}
		for _, m := range b.ModifyAttributes[tag] {
			if m != nil {
				m(tag, &attrs)
			}
		}

		// Step 3: apply Style tokenizer/filter if b.Style != nil.
		if b.Style != nil && len(attrs) > 0 {
			// Run a dedicated single-tag policy to match style tokenization strictly
			// without reimplementing internal CSS parser functions.
			sp, err := (&sanitize.PolicyBuilder{
				Allow: sanitize.Filter{tag: sanitize.NoAttributes},
				Style: b.Style,
			}).Build()
			if err != nil {
				return nil, false
			}
			var tmpBuf strings.Builder
			tmp := &html.Node{Type: html.ElementNode, Data: tag}
			for _, a := range attrs {
				if a.Namespace == "" && a.Key == "style" {
					tmp.Attr = append(tmp.Attr, a)
				}
			}
			if len(tmp.Attr) > 0 {
				if err := html.Render(&tmpBuf, tmp); err != nil {
					return nil, false
				}
				styleHTML := sp.SanitizeString(tmpBuf.String())
				parsedStyle, err := html.ParseFragment(strings.NewReader(styleHTML), refBodyContext)
				if err != nil {
					return nil, false
				}
				var newStyleVal string
				var hasStyle bool
				if len(parsedStyle) == 1 && parsedStyle[0].Type == html.ElementNode {
					for _, a := range parsedStyle[0].Attr {
						if a.Namespace == "" && a.Key == "style" {
							newStyleVal = a.Val
							hasStyle = true
							break
						}
					}
				}
				var replaced []html.Attribute
				keptFirst := false
				for _, a := range attrs {
					if a.Namespace == "" && a.Key == "style" {
						if !keptFirst {
							keptFirst = true
							if hasStyle {
								replaced = append(replaced, html.Attribute{Key: "style", Val: newStyleVal})
							}
						}
						continue
					}
					replaced = append(replaced, a)
				}
				attrs = replaced
			}
		}

		// Step 4: filterAttributes with dedupe (including dropped keys).
		seen2 := make(map[string]bool, len(attrs))
		mustAttrs := b.Must[tag]
		globAllow := b.Allow[sanitize.AllTags]
		var keptAttrs []html.Attribute
		for _, a := range attrs {
			k := refAttrKey(a)
			if seen2[k] {
				continue
			}
			seen2[k] = true
			if v, applies := uris.Validator(tag, k); applies {
				if v == nil || !v(a.Val) {
					continue
				}
			}
			aFlt, inAllow := allowAttrs[k]
			mFlt, inMust := mustAttrs[k]
			if inAllow || inMust {
				if inAllow && (aFlt == nil || !aFlt(a.Val)) {
					continue
				}
				if inMust && (mFlt == nil || !mFlt(a.Val)) {
					continue
				}
				keptAttrs = append(keptAttrs, a)
				continue
			}
			if gFlt, inGlob := globAllow[k]; inGlob {
				if gFlt != nil && gFlt(a.Val) {
					keptAttrs = append(keptAttrs, a)
				}
				continue
			}
			if b.Style != nil && a.Namespace == "" && a.Key == "style" {
				keptAttrs = append(keptAttrs, a)
			}
		}

		// Step 5: check Must.
		for reqKey := range mustAttrs {
			found := false
			for _, a := range keptAttrs {
				if refAttrKey(a) == reqKey {
					found = true
					break
				}
			}
			if !found {
				var out []*html.Node
				for c := n.FirstChild; c != nil; c = c.NextSibling {
					ch, ok := transform(c, depth+1)
					if !ok {
						return nil, false
					}
					out = append(out, ch...)
				}
				return out, true
			}
		}

		newNode := &html.Node{
			Type:     html.ElementNode,
			DataAtom: n.DataAtom,
			Data:     tag,
			Attr:     keptAttrs,
		}
		if refIsLiteralChild(tag) {
			return []*html.Node{newNode}, true
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			ch, ok := transform(c, depth+1)
			if !ok {
				return nil, false
			}
			for _, cc := range ch {
				newNode.AppendChild(cc)
			}
		}
		return []*html.Node{newNode}, true
	}

	var roots []*html.Node
	for _, n := range nodes {
		res, ok := transform(n, 1)
		if !ok {
			return "", false
		}
		roots = append(roots, res...)
	}
	var sb strings.Builder
	for _, r := range roots {
		if err := html.Render(&sb, r); err != nil {
			return "", false
		}
	}
	return sb.String(), true
}

type refBlockAllURIs struct{}

func (refBlockAllURIs) Validator(tag sanitize.TagName, attr sanitize.AttributeName) (sanitize.AttributeFilter, bool) {
	if _, ok := uriattrs.Lookup(tag, attr); ok {
		return func(string) bool { return false }, true
	}
	return nil, false
}

func TestProp_DOMRefinementModel(t *testing.T) {
	t.Parallel()
	rng := rand.New(rand.NewPCG(0x13579bdf, 0x2468ace0))

	// Targeted cutoff cases: smallAttrLimit=16, maxPooledMapSize=64, attrArena, MaxDepth.
	cutoffInputs := make([]string, 0, 32)
	for _, nAttrs := range []int{14, 15, 16, 17, 18, 63, 64, 65} {
		var sb strings.Builder
		sb.WriteString("<div")
		for i := range nAttrs {
			fmt.Fprintf(&sb, ` a%d="%d"`, i, i)
		}
		// Add a duplicate at the end referencing an earlier dropped attr.
		sb.WriteString(` bad="1" bad="2" id="final">ok</div>`)
		cutoffInputs = append(cutoffInputs, sb.String())
	}
	// Duplicate attr slipping attempt right after rejected attr across smallAttrLimit=16.
	cutoffInputs = append(cutoffInputs,
		`<a href="javascript:alert(1)" href="https://example.com" title="x">dup-uri</a>`,
		`<svg><p>in-svg</p></svg><math><mtext><b>in-math</b></mtext></math>`,
		`<plaintext><b>after</b>`,
		`<iframe src="https://example.com"><b>inner</b></iframe>`,
		`<noscript><img src="https://example.com/a.png"></noscript>`,
		`<script>alert(1)</script><style>a{}</style><xmp><p>x</p></xmp>`,
	)

	buildRefPolicy := func(seed int, maxDepth int, modMode int) *sanitize.PolicyBuilder {
		b := &sanitize.PolicyBuilder{
			Allow: sanitize.Filter{
				"div":       {"id": attr.ID, "title": attr.FreeText, "a0": sanitize.AnyValue, "a1": sanitize.AnyValue, "a16": sanitize.AnyValue, "a63": sanitize.AnyValue, "a64": sanitize.AnyValue, "bad": func(string) bool { return false }},
				"span":      {"id": attr.ID, "dir": attr.Dir, "lang": attr.Lang},
				"a":         {"href": sanitize.AnyValue, "title": attr.FreeText, "rel": attr.Rel, "target": match.Exact("_blank").Matcher()},
				"b":         sanitize.NoAttributes,
				"i":         sanitize.NoAttributes,
				"p":         sanitize.NoAttributes,
				"img":       {"src": sanitize.AnyValue, "alt": attr.FreeText, "crossorigin": match.Exact("anonymous").Matcher()},
				"iframe":    {"src": sanitize.AnyValue, "sandbox": sanitize.AnyValue},
				"noscript":  sanitize.NoAttributes,
				"xmp":       sanitize.NoAttributes,
				"plaintext": sanitize.NoAttributes,
				sanitize.AllTags: {
					"data-g": sanitize.AnyValue,
					"title":  func(v string) bool { return v == "safe" },
				},
			},
			Must: sanitize.Filter{
				"a":   {"href": sanitize.AnyValue},
				"img": {"src": sanitize.AnyValue},
			},
			Remove:   map[sanitize.TagName]string{"script": "", "style": " "},
			URIs:     policies.NewURIs(),
			MaxDepth: maxDepth,
		}
		if seed%2 == 0 {
			b.Style = func(_ sanitize.TagName, st sanitize.StyleToken) bool {
				return st.Property == "color" && (st.Expression == "red" || st.Expression == "blue")
			}
		}
		switch modMode {
		case 1:
			// Arena growth cliff: append several attributes.
			b.ModifyAttributes = sanitize.Modifier{
				"div": {func(_ string, attrs *[]html.Attribute) {
					for k := range 10 {
						sanitize.SetAttribute(attrs, fmt.Sprintf("m%d", k), "v")
					}
					sanitize.SetAttribute(attrs, "title", "mod")
				}},
				"a": {func(_ string, attrs *[]html.Attribute) {
					sanitize.SetAttribute(attrs, "rel", "nofollow")
					sanitize.SetAttribute(attrs, "title", "mod")
				}},
			}
		case 2:
			// Shrink / slice front of attrs and add duplicate before filter.
			b.ModifyAttributes = sanitize.Modifier{
				sanitize.AllTags: {func(_ string, attrs *[]html.Attribute) {
					if len(*attrs) > 1 {
						*attrs = (*attrs)[1:]
					}
				}},
				"a": {func(_ string, attrs *[]html.Attribute) {
					*attrs = append(*attrs, html.Attribute{Key: "href", Val: "https://example.com/after"})
				}},
			}
		case 3:
			// Clear attrs on img so Must fails after arena prepare.
			b.ModifyAttributes = sanitize.Modifier{
				"img": {func(_ string, attrs *[]html.Attribute) {
					*attrs = append(*attrs, html.Attribute{Key: "extra", Val: "1"})
					*attrs = (*attrs)[:0]
				}},
			}
		}
		return b
	}

	for mode := range 4 {
		b := buildRefPolicy(mode, 0, mode)
		p := b.MustBuild()
		for i, in := range cutoffInputs {
			want, _ := refSanitize(b, in)
			got := p.SanitizeString(in)
			if got != want {
				t.Fatalf("cutoff mode=%d input[%d] mismatch:\nin:   %q\ngot:  %q\nwant: %q", mode, i, in, got, want)
			}
		}
	}

	// MaxDepth cutoffs: D-1, D, D+1 with elements, comments, removed subtrees, unwrapped chains, and text leaves.
	for _, maxD := range []int{1, 3, 5} {
		b := buildRefPolicy(0, maxD, 0)
		p := b.MustBuild()
		for _, d := range []int{maxD - 1, maxD, maxD + 1} {
			if d < 0 {
				continue
			}
			cases := []string{
				strings.Repeat("<div>", d) + "leaf" + strings.Repeat("</div>", d),
				strings.Repeat("<span>", d) + "<!--c-->" + strings.Repeat("</span>", d),
				strings.Repeat("<div>", d) + "<script>" + strings.Repeat("<div>", 5) + "x" + strings.Repeat("</div>", 5) + "</script>" + strings.Repeat("</div>", d),
				strings.Repeat("<custom>", d) + "<b>x</b>" + strings.Repeat("</custom>", d),
				strings.Repeat("<div>", d) + "<svg>" + strings.Repeat("<g>", 5) + "</g>" + strings.Repeat("</div>", d),
			}
			for ci, in := range cases {
				want, _ := refSanitize(b, in)
				got := p.SanitizeString(in)
				if got != want {
					t.Fatalf("MaxDepth=%d d=%d case=%d mismatch:\nin:   %q\ngot:  %q\nwant: %q", maxD, d, ci, in, got, want)
				}
			}
		}
	}

	// Randomized differential trials.
	tags := []string{"div", "span", "a", "b", "i", "p", "img", "iframe", "script", "style", "svg", "math", "custom", "noscript", "xmp", "plaintext"}
	attrs := []string{"id", "title", "dir", "lang", "href", "src", "rel", "target", "style", "data-g", "bad", "onclick", "sandbox", "crossorigin"}
	vals := []string{"ok", "safe", "ltr", "en", "https://example.com", "javascript:alert(1)", "/rel", "color: red", "color: green", "nofollow", "_blank", "anonymous", "x", ""}
	for trial := range 600 {
		b := buildRefPolicy(trial, 0, trial%4)
		p := b.MustBuild()
		var sb strings.Builder
		nOps := 1 + rng.IntN(16)
		var stack []string
		for range nOps {
			switch rng.IntN(5) {
			case 0, 1:
				tag := tags[rng.IntN(len(tags))]
				sb.WriteByte('<')
				sb.WriteString(tag)
				nA := rng.IntN(6)
				for range nA {
					fmt.Fprintf(&sb, ` %s="%s"`, attrs[rng.IntN(len(attrs))], vals[rng.IntN(len(vals))])
				}
				sb.WriteByte('>')
				stack = append(stack, tag)
			case 2:
				if len(stack) > 0 {
					tName := stack[len(stack)-1]
					stack = stack[:len(stack)-1]
					sb.WriteString("</" + tName + ">")
				}
			case 3:
				sb.WriteString("txt")
			case 4:
				sb.WriteString("<!--c-->")
			}
		}
		in := sb.String()
		want, _ := refSanitize(b, in)
		got := p.SanitizeString(in)
		if got != want {
			t.Fatalf("trial %d mismatch:\nin:   %q\ngot:  %q\nwant: %q", trial, in, got, want)
		}
	}
}

// isVoidElement lists HTML5 void elements (which must not have closing tags).
var isVoidElement = map[string]bool{
	"area": true, "base": true, "br": true, "col": true, "embed": true,
	"hr": true, "img": true, "input": true, "link": true, "meta": true,
	"param": true, "source": true, "track": true, "wbr": true,
}

var dangerousCheckTags = map[string]bool{
	"script": true, "style": true, "iframe": true, "frame": true, "frameset": true,
	"object": true, "embed": true, "applet": true, "base": true, "meta": true,
	"link": true, "form": true, "input": true, "button": true, "textarea": true,
	"select": true, "option": true, "noscript": true, "noembed": true, "noframes": true,
	"xmp": true, "plaintext": true, "template": true, "svg": true, "math": true,
	"foreignobject": true, "animate": true, "set": true, "animatetransform": true,
	"animatemotion": true, "handler": true, "listener": true, "use": true,
	"portal": true, "marquee": true, "isindex": true, "bgsound": true, "title": true,
	"head": true, "html": true, "body": true, "xml": true, "listing": true,
	"param": true, "keygen": true, "menuitem": true, "dialog": true,
}

var badSchemes = []string{
	"javascript:", "vbscript:", "livescript:", "mocha:", "jscript:", "ecmascript:", "file:", "filesystem:", "blob:", "about:",
}

var safeDataMIMEs = map[string]bool{
	"image/gif": true, "image/jpeg": true, "image/png": true, "image/webp": true,
}

type propPolicySpec struct {
	allowedTags map[string]bool
	removedTags map[string]bool
	allowedAttr map[string]map[string]bool
	globalAttr  map[string]bool
	mustAttr    map[string]map[string]bool
	hasStyle    bool
}

func compilePropSpec(b *sanitize.PolicyBuilder) *propPolicySpec {
	s := &propPolicySpec{
		allowedTags: map[string]bool{},
		removedTags: map[string]bool{},
		allowedAttr: map[string]map[string]bool{},
		globalAttr:  map[string]bool{},
		mustAttr:    map[string]map[string]bool{},
		hasStyle:    b.Style != nil,
	}
	for tag := range b.Remove {
		s.removedTags[tag] = true
	}
	for tag, attrs := range b.Allow {
		if tag == sanitize.AllTags {
			for a := range attrs {
				s.globalAttr[a] = true
			}
			continue
		}
		if s.removedTags[tag] {
			continue
		}
		s.allowedTags[tag] = true
		if s.allowedAttr[tag] == nil {
			s.allowedAttr[tag] = map[string]bool{}
		}
		for a := range attrs {
			s.allowedAttr[tag][a] = true
		}
	}
	for tag, attrs := range b.Must {
		if tag == sanitize.AllTags || !s.allowedTags[tag] || s.removedTags[tag] {
			continue
		}
		for a := range attrs {
			s.allowedAttr[tag][a] = true
			if s.mustAttr[tag] == nil {
				s.mustAttr[tag] = map[string]bool{}
			}
			s.mustAttr[tag][a] = true
		}
	}
	if b.Style != nil {
		s.globalAttr["style"] = true
	}
	return s
}

func (s *propPolicySpec) tagOK(tag string) bool {
	return !s.removedTags[tag] && s.allowedTags[tag]
}

func (s *propPolicySpec) attrOK(tag, key string) bool {
	return s.globalAttr[key] || s.allowedAttr[tag][key]
}

func stripCtrlSpace(s string) string {
	var sb strings.Builder
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b > 0x20 && b != 0x7f {
			sb.WriteByte(b)
		}
	}
	return sb.String()
}

func checkOutputWellFormedAndSafe(spec *propPolicySpec, out string, allowRelative, noURIs, strictText bool, styleProps map[string]bool) string {
	if !utf8.ValidString(out) {
		return fmt.Sprintf("invalid UTF-8 in output: %q", out)
	}
	if strings.ContainsRune(out, 0) {
		return fmt.Sprintf("NUL byte in output: %q", out)
	}

	// 1. Tokenizer well-formedness (strict LIFO balance, no void end tags, no dupes, no disallowed).
	z := html.NewTokenizer(strings.NewReader(out))
	var stack []string
	for {
		tt := z.Next()
		switch tt {
		case html.ErrorToken:
			if z.Err() != io.EOF {
				return fmt.Sprintf("tokenizer error: %v", z.Err())
			}
			if len(stack) > 0 {
				return fmt.Sprintf("unclosed tags at EOF: %v", stack)
			}
			goto parsedChecks
		case html.TextToken:
			continue
		case html.CommentToken:
			return fmt.Sprintf("comment survived: %q", string(z.Raw()))
		case html.DoctypeToken:
			return fmt.Sprintf("doctype survived: %q", string(z.Raw()))
		case html.StartTagToken, html.SelfClosingTagToken, html.EndTagToken:
			tok := z.Token()
			tag := strings.ToLower(tok.Data)
			if strictText {
				return fmt.Sprintf("strict policy emitted tag <%s>", tag)
			}
			if !spec.tagOK(tag) {
				return fmt.Sprintf("disallowed tag <%s>", tag)
			}
			if tt == html.EndTagToken {
				if isVoidElement[tag] {
					return fmt.Sprintf("closing tag for void element </%s>", tag)
				}
				if len(stack) == 0 || stack[len(stack)-1] != tag {
					return fmt.Sprintf("mismatched end tag </%s> with stack %v", tag, stack)
				}
				stack = stack[:len(stack)-1]
				continue
			}
			seen := make(map[string]bool, len(tok.Attr))
			for _, a := range tok.Attr {
				k := refAttrKey(a)
				if seen[k] {
					return fmt.Sprintf("duplicate attr %q on <%s>", k, tag)
				}
				seen[k] = true
				if msg := checkSafeAttr(spec, tag, a, allowRelative, noURIs, styleProps); msg != "" {
					return msg
				}
			}
			if tt == html.StartTagToken && !isVoidElement[tag] {
				stack = append(stack, tag)
			}
		}
	}

parsedChecks:
	// 2. Fragment parsing (scripting=true/false) + full doc parsing.
	for _, scripting := range []bool{true, false} {
		nodes, err := html.ParseFragmentWithOptions(
			strings.NewReader(out),
			refBodyContext,
			html.ParseOptionEnableScripting(scripting),
		)
		if err != nil {
			return fmt.Sprintf("ParseFragment(scripting=%v) failed: %v", scripting, err)
		}
		for _, root := range nodes {
			for n := range root.Descendants() {
				if msg := checkSafeNode(spec, n, allowRelative, noURIs, strictText, styleProps); msg != "" {
					return fmt.Sprintf("fragment(scripting=%v): %s", scripting, msg)
				}
			}
		}
	}

	fullDoc := "<!doctype html><html><head></head><body>" + out + "</body></html>"
	for _, scripting := range []bool{true, false} {
		doc, err := html.ParseWithOptions(
			strings.NewReader(fullDoc),
			html.ParseOptionEnableScripting(scripting),
		)
		if err != nil {
			return fmt.Sprintf("ParseWithOptions(scripting=%v) failed: %v", scripting, err)
		}
		var head, body *html.Node
		for n := range doc.Descendants() {
			if n.Type == html.ElementNode {
				if n.Data == "head" && head == nil {
					head = n
				}
				if n.Data == "body" && body == nil {
					body = n
				}
			}
		}
		if head != nil && head.FirstChild != nil {
			return fmt.Sprintf("fulldoc(scripting=%v): injected into <head>", scripting)
		}
		if body == nil {
			return fmt.Sprintf("fulldoc(scripting=%v): missing <body>", scripting)
		}
		for c := body.FirstChild; c != nil; c = c.NextSibling {
			for n := range c.Descendants() {
				if msg := checkSafeNode(spec, n, allowRelative, noURIs, strictText, styleProps); msg != "" {
					return fmt.Sprintf("fulldoc(scripting=%v): %s", scripting, msg)
				}
			}
		}
	}

	// 3. Host container isolation.
	for _, host := range []string{"div", "section", "article", "p", "span", "td"} {
		const bid = "prop-host-id"
		var wrapped string
		if host == "td" {
			wrapped = `<!doctype html><html><head></head><body><table><tbody><tr><td id="` + bid + `">` + out + `</td></tr></tbody></table></body></html>`
		} else {
			wrapped = `<!doctype html><html><head></head><body><` + host + ` id="` + bid + `">` + out + `</` + host + `></body></html>`
		}
		doc, err := html.ParseWithOptions(strings.NewReader(wrapped), html.ParseOptionEnableScripting(true))
		if err != nil {
			return fmt.Sprintf("host(%s): parse failed: %v", host, err)
		}
		var head, body, boundary *html.Node
		for n := range doc.Descendants() {
			if n.Type != html.ElementNode {
				continue
			}
			if n.Data == "head" && head == nil {
				head = n
			}
			if n.Data == "body" && body == nil {
				body = n
			}
			for _, a := range n.Attr {
				if a.Key == "id" && a.Val == bid {
					boundary = n
				}
			}
		}
		if head != nil && head.FirstChild != nil {
			return fmt.Sprintf("host(%s): breakout into <head>", host)
		}
		if boundary == nil {
			return fmt.Sprintf("host(%s): boundary destroyed", host)
		}
		if (host == "div" || host == "section" || host == "article") && (body.FirstChild != boundary || body.LastChild != boundary) {
			return fmt.Sprintf("host(%s): container breakout outside #%s", host, bid)
		}
	}
	return ""
}

func checkSafeNode(spec *propPolicySpec, n *html.Node, allowRelative, noURIs, strictText bool, styleProps map[string]bool) string {
	switch n.Type {
	case html.TextNode:
		return ""
	case html.ElementNode:
		tag := strings.ToLower(n.Data)
		if strictText {
			return fmt.Sprintf("strict emitted <%s>", tag)
		}
		if n.Namespace != "" {
			return fmt.Sprintf("foreign namespace <%s> (%s)", tag, n.Namespace)
		}
		if !spec.tagOK(tag) {
			return fmt.Sprintf("disallowed tag <%s>", tag)
		}
		if dangerousCheckTags[tag] && !spec.tagOK(tag) {
			return fmt.Sprintf("dangerous tag <%s>", tag)
		}
		seen := make(map[string]bool, len(n.Attr))
		for _, a := range n.Attr {
			k := refAttrKey(a)
			if seen[k] {
				return fmt.Sprintf("duplicate attr %q on <%s>", k, tag)
			}
			seen[k] = true
			if msg := checkSafeAttr(spec, tag, a, allowRelative, noURIs, styleProps); msg != "" {
				return msg
			}
		}
		for req := range spec.mustAttr[tag] {
			if !seen[req] {
				return fmt.Sprintf("tag <%s> missing Must attr %q", tag, req)
			}
		}
		return ""
	default:
		return fmt.Sprintf("disallowed node type %v", n.Type)
	}
}

func checkSafeAttr(spec *propPolicySpec, tag string, a html.Attribute, allowRelative, noURIs bool, styleProps map[string]bool) string {
	k := refAttrKey(a)
	lk := strings.ToLower(strings.TrimSpace(k))
	cleaned := strings.ToLower(stripCtrlSpace(lk))
	if strings.HasPrefix(cleaned, "on") && len(cleaned) > 2 {
		return fmt.Sprintf("event handler %q on <%s>", k, tag)
	}
	if !spec.attrOK(tag, k) {
		return fmt.Sprintf("disallowed attr %q on <%s>", k, tag)
	}
	if kind, isURI := uriattrs.Lookup(tag, lk); isURI {
		if noURIs {
			return fmt.Sprintf("URI attr %q survived with nil URIs on <%s>", k, tag)
		}
		switch kind {
		case uriattrs.Blocked:
			return fmt.Sprintf("blocked URI attr %q survived on <%s>", k, tag)
		case uriattrs.ResourceSet:
			for _, entry := range strings.Split(a.Val, ",") {
				fields := strings.Fields(strings.TrimSpace(entry))
				if len(fields) == 0 {
					continue
				}
				if msg := checkSafeURIVal(fields[0], allowRelative); msg != "" {
					return msg
				}
			}
		case uriattrs.Fragment:
			if len(a.Val) < 2 || a.Val[0] != '#' {
				return fmt.Sprintf("invalid fragment %q on <%s %s>", a.Val, tag, k)
			}
		default:
			if msg := checkSafeURIVal(a.Val, allowRelative); msg != "" {
				return msg
			}
		}
	}
	if lk == "style" && styleProps != nil {
		norm := strings.ToLower(stripCtrlSpace(a.Val))
		for _, bad := range []string{"javascript:", "vbscript:", "expression(", "-moz-binding", "behavior:", "@import", "data:text/html", "data:image/svg"} {
			if strings.Contains(norm, bad) {
				return fmt.Sprintf("dangerous CSS %q in <%s style=%q>", bad, tag, a.Val)
			}
		}
		for _, decl := range strings.Split(a.Val, ";") {
			decl = strings.TrimSpace(decl)
			if decl == "" {
				continue
			}
			prop, _, ok := strings.Cut(decl, ":")
			if !ok {
				return fmt.Sprintf("malformed CSS decl %q", decl)
			}
			prop = strings.ToLower(strings.TrimSpace(prop))
			if !styleProps[prop] {
				return fmt.Sprintf("disallowed CSS prop %q", prop)
			}
		}
	}
	return ""
}

func checkSafeURIVal(val string, allowRelative bool) string {
	norm := strings.ToLower(stripCtrlSpace(val))
	for _, bad := range badSchemes {
		if strings.HasPrefix(norm, bad) {
			return fmt.Sprintf("dangerous scheme %q in %q", bad, val)
		}
	}
	if strings.HasPrefix(norm, "data:") {
		rest := norm[len("data:"):]
		mime := rest
		if i := strings.IndexAny(rest, ";,"); i >= 0 {
			mime = rest[:i]
		}
		if !safeDataMIMEs[mime] {
			return fmt.Sprintf("unsafe data MIME %q", mime)
		}
	}
	if !allowRelative && (!strings.Contains(norm, ":") || strings.HasPrefix(norm, "//") || strings.HasPrefix(norm, "/")) {
		return fmt.Sprintf("relative URI %q when blocked", val)
	}
	return ""
}

func canonicalDOMSignature(nodes []*html.Node, stripPreLeadingNL bool) string {
	var sb strings.Builder
	var walk func(n *html.Node)
	walk = func(n *html.Node) {
		switch n.Type {
		case html.TextNode:
			data := n.Data
			if stripPreLeadingNL && n.Parent != nil && n.Parent.Type == html.ElementNode && n.Parent.Data == "pre" && n.PrevSibling == nil {
				data = strings.TrimPrefix(data, "\n")
			}
			fmt.Fprintf(&sb, "T(%q);", data)
		case html.ElementNode:
			fmt.Fprintf(&sb, "E(%s:%s[", n.Namespace, n.Data)
			attrs := make([]string, len(n.Attr))
			for i, a := range n.Attr {
				attrs[i] = fmt.Sprintf("%s=%q", refAttrKey(a), a.Val)
			}
			slices.Sort(attrs)
			sb.WriteString(strings.Join(attrs, ","))
			sb.WriteString("]{")
			for c := n.FirstChild; c != nil; c = c.NextSibling {
				walk(c)
			}
			sb.WriteString("});")
		default:
			fmt.Fprintf(&sb, "N(%d,%q);", n.Type, n.Data)
		}
	}
	for _, n := range nodes {
		walk(n)
	}
	return sb.String()
}

func collectTagsAndAttrs(t *testing.T, htmlStr string) (tags map[string]bool, attrs map[string]bool) {
	t.Helper()
	tags = map[string]bool{}
	attrs = map[string]bool{}
	nodes, err := html.ParseFragmentWithOptions(strings.NewReader(htmlStr), refBodyContext, html.ParseOptionEnableScripting(true))
	if err != nil {
		t.Fatalf("collectTagsAndAttrs parse failed for %q: %v", htmlStr, err)
	}
	for _, root := range nodes {
		for n := range root.Descendants() {
			if n.Type != html.ElementNode {
				continue
			}
			tags[n.Data] = true
			for _, a := range n.Attr {
				attrs[n.Data+"\x00"+refAttrKey(a)+"\x00"+a.Val] = true
			}
		}
	}
	return tags, attrs
}

func domSignature(nodes []*html.Node) string {
	var sb strings.Builder
	var walk func(n *html.Node)
	walk = func(n *html.Node) {
		switch n.Type {
		case html.TextNode:
			fmt.Fprintf(&sb, "T(%q);", n.Data)
		case html.ElementNode:
			fmt.Fprintf(&sb, "E(%s:%s[", n.Namespace, n.Data)
			for i, a := range n.Attr {
				if i > 0 {
					sb.WriteByte(',')
				}
				fmt.Fprintf(&sb, "%s=%q", refAttrKey(a), a.Val)
			}
			sb.WriteString("]{")
			for c := n.FirstChild; c != nil; c = c.NextSibling {
				walk(c)
			}
			sb.WriteString("});")
		default:
			fmt.Fprintf(&sb, "N(%d,%q);", n.Type, n.Data)
		}
	}
	for _, n := range nodes {
		walk(n)
	}
	return sb.String()
}

func genRawAdversarialHTML(rng *rand.Rand) string {
	tags := []string{
		"a", "b", "i", "u", "p", "div", "span", "img", "br", "code", "pre",
		"table", "tbody", "thead", "tfoot", "tr", "td", "th", "caption", "colgroup", "col",
		"ul", "ol", "li", "blockquote", "q", "del", "ins", "details", "summary",
		"map", "area", "figure", "figcaption", "form", "input", "button", "textarea",
		"select", "option", "optgroup", "marquee", "object", "applet", "template",
		"script", "style", "iframe", "noscript", "noembed", "noframes", "xmp", "plaintext",
		"title", "svg", "math", "mtext", "mglyph", "malignmark", "annotation-xml",
		"foreignObject", "desc", "animate", "set", "use", "html", "head", "body", "custom",
	}
	attrNames := []string{
		"href", "src", "srcset", "alt", "title", "id", "dir", "lang", "rel", "target",
		"cite", "crossorigin", "name", "usemap", "shape", "coords", "open", "colspan", "rowspan",
		"style", "onclick", "onerror", "onload", "OnMouseOver", "xlink:href", "xml:base",
		"xmlns", "srcdoc", "formaction", "action", "ping", "data", "sandbox", "headers",
	}
	attrVals := []string{
		"https://example.com/ok", "/rel/path", "#frag", "javascript:alert(1)",
		"&#106;avascript:alert(1)", "java\tscript:alert(1)", "vbscript:msgbox(1)",
		"data:text/html,<script>alert(1)</script>", "data:image/svg+xml,<svg onload=alert(1)>",
		"data:image/png;base64,iVBORw0KGgo=", "//evil.example/a",
		"color: red", "color: red; background: url(javascript:alert(1))", "width: expression(1)",
		"allow-scripts allow-same-origin", "nofollow", "opener", "_top", "x", "",
		`</style><img src=x onerror=alert(1)>`, `</noscript><script>alert(1)</script>`,
		`--><script>alert(1)</script>`, "</div><script>alert(1)</script>",
	}
	rawFrags := []string{
		"hello", "<script>alert(1)</script>", "<img src=x onerror=alert(1)>",
		"</style><img src=x onerror=alert(1)>", "</noscript><svg onload=alert(1)>",
		"</div><script>alert(1)</script>", "</td></tr></tbody></table><script>alert(1)</script>",
		"<!--", "-->", "<!-->", "--!>", "<![CDATA[", "]]>", "<?xml version='1.0'?>",
		"<!DOCTYPE html>", "\x00", "&lt;script&gt;", "<svg><style>", "<math><mtext>",
		"<marquee>", "<button>", "<template>", "<table>", "<a href='https://example.com'>",
		"</a>", "<p>", "</p>", "<div>", "</div>",
	}
	seps := []string{" ", "/", "\t", "\n", "\r", "\f"}
	quotes := [][2]string{{`"`, `"`}, {`'`, `'`}, {"", ""}, {"`", "`"}, {`"`, ""}}

	var sb strings.Builder
	nOps := 1 + rng.IntN(14)
	var open []string
	for range nOps {
		switch rng.IntN(7) {
		case 0, 1, 2:
			tag := tags[rng.IntN(len(tags))]
			emit := tag
			if rng.IntN(3) == 1 {
				emit = strings.ToUpper(tag)
			}
			sb.WriteByte('<')
			sb.WriteString(emit)
			nA := rng.IntN(4)
			var last string
			for range nA {
				sb.WriteString(seps[rng.IntN(len(seps))])
				an := attrNames[rng.IntN(len(attrNames))]
				if last != "" && rng.IntN(4) == 0 {
					an = last
				}
				last = an
				sb.WriteString(an)
				if rng.IntN(5) != 0 {
					q := quotes[rng.IntN(len(quotes))]
					sb.WriteByte('=')
					sb.WriteString(q[0])
					sb.WriteString(attrVals[rng.IntN(len(attrVals))])
					sb.WriteString(q[1])
				}
			}
			if rng.IntN(5) == 0 {
				sb.WriteString("/>")
			} else {
				sb.WriteByte('>')
				open = append(open, tag)
			}
		case 3:
			if len(open) > 0 {
				i := rng.IntN(len(open))
				sb.WriteString("</" + open[i] + ">")
				open = append(open[:i], open[i+1:]...)
			}
		case 4:
			sb.WriteString("</" + tags[rng.IntN(len(tags))] + ">")
		case 5, 6:
			sb.WriteString(rawFrags[rng.IntN(len(rawFrags))])
		}
	}
	return sb.String()
}

func TestProp_NoInjectionsAndWellFormedHTML(t *testing.T) {
	t.Parallel()

	ugcB := policies.UserGeneratedContent()
	ugcP := ugcB.MustBuild()
	strictB := policies.Strict()
	strictP := strictB.MustBuild()
	baseB := policies.Base()
	baseP := baseB.MustBuild()

	richB := policies.UserGeneratedContent()
	richB.Allow["iframe"] = sanitize.Attributes{"src": sanitize.AnyValue, "sandbox": sanitize.AnyValue}
	policies.AddIFrameSandbox(richB, policies.SandboxAllowForms)
	richB.Style = func(_ sanitize.TagName, st sanitize.StyleToken) bool {
		return !st.Important && st.Property == "color" && (st.Expression == "red" || st.Expression == "blue")
	}
	richP := richB.MustBuild()

	type target struct {
		name          string
		b             *sanitize.PolicyBuilder
		p             *sanitize.Policy
		allowRelative bool
		noURIs        bool
		strictText    bool
		styleProps    map[string]bool
	}
	targets := []target{
		{"UGC", ugcB, ugcP, true, false, false, nil},
		{"Strict", strictB, strictP, false, true, true, nil},
		{"Base", baseB, baseP, true, false, false, nil},
		{"Rich", richB, richP, true, false, false, map[string]bool{"color": true}},
	}

	// Deterministic targeted HTML5 scope-marker / mXSS / breakout corpus.
	seeded := []string{
		`<p>before<div id="x">inside</div>after</p>`,
		`<p><marquee><div>x</div></marquee></p>`,
		`<a href="https://example.com"><marquee><a href="https://evil.example">nested</a></marquee></a>`,
		`<a href="https://example.com"><button><a href="https://evil.example">nested</a></button></a>`,
		`<a href="https://example.com"><object><a href="https://evil.example">nested</a></object></a>`,
		`<math><mtext><table><mglyph><style><!--</style><img title="--&gt;&lt;img src=1 onerror=alert(1)&gt;">`,
		`<form><math><mtext></form><form><mglyph><style></math><img src=x onerror=alert(1)></style></form>`,
		`<noscript><p title="</noscript><img src=x onerror=alert(1)>">text</p></noscript>`,
		`<select><template><script>alert(1)</script></template></select>`,
		`<svg><foreignObject><iframe srcdoc="<script>alert(1)</script>"></iframe></foreignObject></svg>`,
		`<table><tbody><tr><td>a</td></tr></tbody></table></div><script>alert(1)</script>`,
		`<svg><desc><script>alert(1)</script></desc></svg>`,
		`<svg><title><img src=x onerror=alert(1)></title></svg>`,
		`<svg><br>inside</br></svg>`,
		`<p><table><tbody><tr><td><svg><p>x</p></svg></td></tr></tbody></table></p>`,
		`<iframe src="https://example.com" sandbox="allow-scripts allow-same-origin" srcdoc="<script>alert(1)</script>">fallback</iframe>`,
		`<a href="https://example.com" onclick="alert(1)" style="color: red; background: url(javascript:alert(1))">link</a>`,
	}

	rng := rand.New(rand.NewPCG(0xdeadbeef, 0xcafebabe))
	inputs := make([]string, 0, len(seeded)+800)
	inputs = append(inputs, seeded...)
	for range 800 {
		inputs = append(inputs, genRawAdversarialHTML(rng))
	}

	var idempotenceFailures []string
	var roundtripFailures []string

	for _, tg := range targets {
		spec := compilePropSpec(tg.b)
		for idx, in := range inputs {
			out := tg.p.SanitizeString(in)
			// (a)+(b) Zero injections and strict tokenizer well-formedness.
			if msg := checkOutputWellFormedAndSafe(spec, out, tg.allowRelative, tg.noURIs, tg.strictText, tg.styleProps); msg != "" {
				// Shrink to minimal failing input!
				minIn := ddminString(in, func(cand string) bool {
					return checkOutputWellFormedAndSafe(spec, tg.p.SanitizeString(cand), tg.allowRelative, tg.noURIs, tg.strictText, tg.styleProps) != ""
				})
				minOut := tg.p.SanitizeString(minIn)
				minMsg := checkOutputWellFormedAndSafe(spec, minOut, tg.allowRelative, tg.noURIs, tg.strictText, tg.styleProps)
				t.Errorf("[%s] injection/well-formedness failure (input #%d):\n  msg:    %s\n  minIn:  %q\n  minOut: %q",
					tg.name, idx, minMsg, minIn, minOut)
				break
			}

			// (c) 3-generation mXSS stability + check DOM roundtrip & fixpoint idempotence.
			cur := out
			for gen := 1; gen <= 3; gen++ {
				scripting := gen%2 == 1
				nodes, err := html.ParseFragmentWithOptions(
					strings.NewReader(cur),
					refBodyContext,
					html.ParseOptionEnableScripting(scripting),
				)
				if err != nil {
					t.Errorf("[%s] gen %d parse failed for %q: %v", tg.name, gen, cur, err)
					break
				}
				var sb strings.Builder
				for _, n := range nodes {
					if err := html.Render(&sb, n); err != nil {
						t.Errorf("[%s] gen %d render failed: %v", tg.name, gen, err)
						break
					}
				}
				next := sb.String()
				if msg := checkOutputWellFormedAndSafe(spec, next, tg.allowRelative, tg.noURIs, tg.strictText, tg.styleProps); msg != "" {
					t.Errorf("[%s] gen %d mXSS security failure:\n  msg: %s\n  in:  %q\n  out: %q\n  gen: %q",
						tg.name, gen, msg, in, out, next)
					break
				}
				cur = next
			}

			// Record DOM roundtrip drift (scripting=true and scripting=false).
			nodesT, errT := html.ParseFragmentWithOptions(strings.NewReader(out), refBodyContext, html.ParseOptionEnableScripting(true))
			nodesF, errF := html.ParseFragmentWithOptions(strings.NewReader(out), refBodyContext, html.ParseOptionEnableScripting(false))
			if errT == nil && errF == nil {
				sigT := domSignature(nodesT)
				sigF := domSignature(nodesF)
				if sigT != sigF && len(roundtripFailures) < 5 {
					minIn := ddminString(in, func(cand string) bool {
						o := tg.p.SanitizeString(cand)
						nt, e1 := html.ParseFragmentWithOptions(strings.NewReader(o), refBodyContext, html.ParseOptionEnableScripting(true))
						nf, e2 := html.ParseFragmentWithOptions(strings.NewReader(o), refBodyContext, html.ParseOptionEnableScripting(false))
						return e1 == nil && e2 == nil && domSignature(nt) != domSignature(nf)
					})
					minOut := tg.p.SanitizeString(minIn)
					roundtripFailures = append(roundtripFailures, fmt.Sprintf("[%s] scripting=true vs false diff: minIn=%q minOut=%q", tg.name, minIn, minOut))
				}
			}

			// Record fixpoint idempotence / monotonicity / convergence.
			out2 := tg.p.SanitizeString(out)
			if tg.strictText || tg.name == "Base" {
				if out2 != out && len(idempotenceFailures) < 8 {
					minIn := ddminString(in, func(cand string) bool {
						o1 := tg.p.SanitizeString(cand)
						o2 := tg.p.SanitizeString(o1)
						return o1 != o2
					})
					m1 := tg.p.SanitizeString(minIn)
					m2 := tg.p.SanitizeString(m1)
					idempotenceFailures = append(idempotenceFailures, fmt.Sprintf("[%s] non-idempotent: minIn=%q\n    out1=%q\n    out2=%q", tg.name, minIn, m1, m2))
				}
			} else {
				if msg := checkOutputWellFormedAndSafe(spec, out2, tg.allowRelative, tg.noURIs, tg.strictText, tg.styleProps); msg != "" {
					t.Errorf("[%s] pass-2 security/well-formedness failure:\n  msg:  %s\n  in:   %q\n  out1: %q\n  out2: %q", tg.name, msg, in, out, out2)
					break
				}
				tags1, attrs1 := collectTagsAndAttrs(t, out)
				tags2, attrs2 := collectTagsAndAttrs(t, out2)
				for tag := range tags2 {
					if !tags1[tag] && len(idempotenceFailures) < 8 {
						idempotenceFailures = append(idempotenceFailures, fmt.Sprintf("[%s] non-monotonic tag <%s> appeared in out2:\n    in=%q\n    out1=%q\n    out2=%q", tg.name, tag, in, out, out2))
					}
				}
				for attrKey := range attrs2 {
					if !attrs1[attrKey] && len(idempotenceFailures) < 8 {
						idempotenceFailures = append(idempotenceFailures, fmt.Sprintf("[%s] non-monotonic attr %q appeared in out2:\n    in=%q\n    out1=%q\n    out2=%q", tg.name, attrKey, in, out, out2))
					}
				}
				out3 := tg.p.SanitizeString(out2)
				n2, e2 := html.ParseFragmentWithOptions(strings.NewReader(out2), refBodyContext, html.ParseOptionEnableScripting(true))
				n3, e3 := html.ParseFragmentWithOptions(strings.NewReader(out3), refBodyContext, html.ParseOptionEnableScripting(true))
				if e2 == nil && e3 == nil && canonicalDOMSignature(n2, true) != canonicalDOMSignature(n3, true) && len(idempotenceFailures) < 8 {
					idempotenceFailures = append(idempotenceFailures, fmt.Sprintf("[%s] did not converge by pass 3:\n    in=%q\n    out1=%q\n    out2=%q\n    out3=%q", tg.name, in, out, out2, out3))
				}
			}
		}
	}

	// Verify marquee scope-marker inputs are now exact canonicalized-DOM fixpoints.
	for _, tg := range []target{targets[0], targets[3]} {
		for _, in := range []string{`<p><marquee><div>`, `<a href="m"><marquee><a href="e">`} {
			o1 := tg.p.SanitizeString(in)
			o2 := tg.p.SanitizeString(o1)
			n1, e1 := html.ParseFragmentWithOptions(strings.NewReader(o1), refBodyContext, html.ParseOptionEnableScripting(true))
			n2, e2 := html.ParseFragmentWithOptions(strings.NewReader(o2), refBodyContext, html.ParseOptionEnableScripting(true))
			if e1 != nil || e2 != nil || canonicalDOMSignature(n1, false) != canonicalDOMSignature(n2, false) {
				t.Errorf("[%s] marquee input %q not a canonicalized-DOM fixpoint:\n    o1=%q\n    o2=%q", tg.name, in, o1, o2)
			}
		}
	}

	if len(roundtripFailures) > 0 {
		t.Errorf("scripting differential failures:\n%s", strings.Join(roundtripFailures, "\n"))
	}
	if len(idempotenceFailures) > 0 {
		t.Errorf("idempotence failures:\n%s", strings.Join(idempotenceFailures, "\n"))
	}
}

type chunkReader struct {
	data  []byte
	pos   int
	sizes []int
	idx   int
}

func (c *chunkReader) Read(p []byte) (int, error) {
	if c.pos >= len(c.data) {
		return 0, io.EOF
	}
	sz := 1
	if len(c.sizes) > 0 {
		sz = c.sizes[c.idx%len(c.sizes)]
		c.idx++
	}
	n := min(len(p), sz, len(c.data)-c.pos)
	copy(p, c.data[c.pos:c.pos+n])
	c.pos += n
	return n, nil
}

type errReader struct {
	err error
}

func (e errReader) Read([]byte) (int, error) { return 0, e.err }

func TestProp_StatefulSingletonReuseAndStreaming(t *testing.T) {
	t.Parallel()
	rng := rand.New(rand.NewPCG(0xabcdef01, 0x10203040))

	b := policies.UserGeneratedContent()
	b.MaxDepth = 16
	b.ModifyAttributes["span"] = append(b.ModifyAttributes["span"], func(_ string, attrs *[]html.Attribute) {
		for _, a := range *attrs {
			if a.Key == "data-panic" {
				panic("boom")
			}
		}
	})
	b.Allow["span"] = sanitize.Attributes{"data-panic": sanitize.AnyValue}
	shared := b.MustBuild()

	corpus := []string{
		"",
		`<p>hello <b>world</b></p>`,
		`<a href="https://example.com" rel="external" onclick="bad()">link</a>`,
		`<span data-panic="1">boom</span>`,
		strings.Repeat("<div>", 20) + "deep" + strings.Repeat("</div>", 20),
		`<div ` + strings.Repeat(`x="1" `, 20) + `id="a">many16</div>`,
		`<div ` + strings.Repeat(`x="1" `, 70) + `id="b">many64</div>`,
		`<img src="https://example.com/a.png" alt="ok">`,
		`<script>alert(1)</script><svg><p>x</p></svg>`,
	}

	for traceIdx := range 80 {
		for range 8 {
			in := corpus[rng.IntN(len(corpus))]
			fresh := b.MustBuild()

			var tr sanitize.Trace
			gotInsp := shared.SanitizeStringInspect(in, tr.Inspector())
			gotStr := shared.SanitizeString(in)
			gotBytes := string(shared.SanitizeBytes([]byte(in)))
			want := fresh.SanitizeString(in)

			if gotStr != want || gotInsp != want || gotBytes != want {
				t.Fatalf("trace %d divergence for %q: str=%q insp=%q bytes=%q want=%q",
					traceIdx, in, gotStr, gotInsp, gotBytes, want)
			}
			if len(tr.Errors) > 0 && gotInsp != "" {
				t.Fatalf("trace %d failed open with errors %v for %q: got %q", traceIdx, tr.Errors, in, gotInsp)
			}

			// Streaming chunk homomorphism: 1-byte reads and random chunks.
			var buf1, bufR bytes.Buffer
			if err := shared.Sanitize(&buf1, &chunkReader{data: []byte(in), sizes: []int{1}}); err != nil {
				t.Fatalf("1-byte stream error: %v", err)
			}
			sizes := []int{1 + rng.IntN(5), 1 + rng.IntN(13), 1 + rng.IntN(3)}
			if err := shared.Sanitize(&bufR, &chunkReader{data: []byte(in), sizes: sizes}); err != nil {
				t.Fatalf("rand-chunk stream error: %v", err)
			}
			if buf1.String() != want || bufR.String() != want {
				t.Fatalf("chunk homomorphism failed for %q: buf1=%q bufR=%q want=%q", in, buf1.String(), bufR.String(), want)
			}
		}
	}

	// I/O error propagation must write 0 bytes.
	ioErr := errors.New("disk read error")
	var dst bytes.Buffer
	if err := shared.Sanitize(&dst, errReader{err: ioErr}); !errors.Is(err, ioErr) || dst.Len() != 0 {
		t.Fatalf("expected ioErr and 0 bytes, got err=%v len=%d", err, dst.Len())
	}

	// MaxDepth & panic fail closed with 0 bytes written and OnError invoked.
	for _, failIn := range []string{
		`<span data-panic="1">boom</span>`,
		strings.Repeat("<div>", 20) + "deep" + strings.Repeat("</div>", 20),
	} {
		var out bytes.Buffer
		var gotErr bool
		err := shared.SanitizeInspect(&out, strings.NewReader(failIn), &sanitize.Inspector{
			OnError: func(string, error) { gotErr = true },
		})
		if err != nil || out.Len() != 0 || !gotErr {
			t.Fatalf("fail-closed check failed for %q: err=%v len=%d gotErr=%v", failIn, err, out.Len(), gotErr)
		}
	}

	// Live-wiring & base->empty override on PolicyBuilder.
	bA := policies.Base()
	bA.Allow["b"] = sanitize.NoAttributes
	pA := bA.MustBuild()
	bA.Allow = sanitize.Filter{} // override non-empty base with empty
	pEmpty := bA.MustBuild()
	if pA.SanitizeString("<b>x</b>") != "<b>x</b>" || pEmpty.SanitizeString("<b>x</b>") != "x" {
		t.Fatalf("live-wiring/empty-override failed: pA=%q pEmpty=%q", pA.SanitizeString("<b>x</b>"), pEmpty.SanitizeString("<b>x</b>"))
	}
}

func TestProp_ConcurrentPolicyRace(t *testing.T) {
	t.Parallel()
	b := policies.UserGeneratedContent()
	b.MaxDepth = 16
	b.Allow["span"] = sanitize.Attributes{"data-panic": sanitize.AnyValue}
	b.ModifyAttributes["span"] = append(b.ModifyAttributes["span"], func(_ string, attrs *[]html.Attribute) {
		for _, a := range *attrs {
			if a.Key == "data-panic" {
				panic("race-boom")
			}
		}
	})
	p := b.MustBuild()

	inputs := []string{
		`<a href="https://example.com" rel="external author">link</a>`,
		`<div ` + strings.Repeat(`id="x" `, 70) + `>ok</div>`,
		strings.Repeat("<div>", 20) + "deep" + strings.Repeat("</div>", 20),
		`<span data-panic="1">boom</span>`,
		`<img src="https://example.com/a.png" alt="ok">`,
	}

	var wg sync.WaitGroup
	for g := range 4 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range 100 {
				in := inputs[(id+i)%len(inputs)]
				_ = p.SanitizeString(in)
				_ = p.SanitizeBytes([]byte(in))
				var buf bytes.Buffer
				_ = p.Sanitize(&buf, strings.NewReader(in))
				var tr sanitize.Trace
				_ = p.SanitizeStringInspect(in, tr.Inspector())
			}
		}(g)
	}
	wg.Wait()
}
