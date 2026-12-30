package fuzzers

import (
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/empijei/go-html-sanitizer/sanitize"
	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

// dangerousTags are HTML, SVG, and MathML elements capable of executing scripts,
// loading active content, altering document semantics/base URLs, or enabling
// rawtext/foreign-content parsing confusion.
var dangerousTags = map[string]struct{}{
	"script":           {},
	"style":            {},
	"iframe":           {},
	"frame":            {},
	"frameset":         {},
	"object":           {},
	"embed":            {},
	"applet":           {},
	"base":             {},
	"meta":             {},
	"link":             {},
	"form":             {},
	"input":            {},
	"button":           {},
	"textarea":         {},
	"select":           {},
	"option":           {},
	"noscript":         {},
	"noembed":          {},
	"noframes":         {},
	"xmp":              {},
	"plaintext":        {},
	"template":         {},
	"svg":              {},
	"math":             {},
	"foreignobject":    {},
	"animate":          {},
	"set":              {},
	"animatetransform": {},
	"animatemotion":    {},
	"handler":          {},
	"listener":         {},
	"use":              {},
	"portal":           {},
	"marquee":          {},
	"isindex":          {},
	"bgsound":          {},
	"title":            {},
	"head":             {},
	"html":             {},
	"body":             {},
	"xml":              {},
	"listing":          {},
	"param":            {},
	"keygen":           {},
	"menuitem":         {},
	"dialog":           {},
}

// dangerousEventAttrs lists non-"on*" attributes that can still trigger script
// execution, active loads, or SVG/SMIL attribute animations.
var dangerousEventAttrs = map[string]struct{}{
	"fscommand":       {},
	"seeksegmenttime": {},
	"srcdoc":          {},
	"formaction":      {},
	"dynsrc":          {},
	"lowsrc":          {},
	"attributename":   {},
	"xlink:href":      {},
	"xml:base":        {},
	"xmlns":           {},
}

// uriBearingAttrs lists attributes that browsers interpret as URLs or URL lists.
var uriBearingAttrs = map[string]bool{
	"href":        true,
	"src":         true,
	"srcset":      true,
	"imagesrcset": true,
	"cite":        true,
	"action":      true,
	"formaction":  true,
	"poster":      true,
	"data":        true,
	"codebase":    true,
	"background":  true,
	"ping":        true,
	"usemap":      true,
	"longdesc":    true,
	"manifest":    true,
	"archive":     true,
	"classid":     true,
	"xlink:href":  true,
	"dynsrc":      true,
	"lowsrc":      true,
}

// dangerousSchemes lists URI schemes that must never survive sanitization.
var dangerousSchemes = []string{
	"javascript:",
	"vbscript:",
	"livescript:",
	"mocha:",
	"jscript:",
	"ecmascript:",
	"file:",
	"filesystem:",
	"blob:",
	"about:",
}

// allowedSafeDataMIMEs lists the only data: MIME types accepted by the built-in
// policies.NewURIs() data URI filter.
var allowedSafeDataMIMEs = map[string]bool{
	"image/gif":  true,
	"image/jpeg": true,
	"image/png":  true,
	"image/webp": true,
}

type oracleOptions struct {
	// allowRelative controls whether relative URIs are allowed.
	allowRelative bool
	// checkNoURIs asserts that no URI-bearing attribute survives at all.
	checkNoURIs bool
	// checkStrictTextOnly asserts that no HTML elements survive at all.
	checkStrictTextOnly bool
	// expectedIframeSandbox, if non-nil, requires every surviving <iframe>
	// to have a sandbox attribute equal to *expectedIframeSandbox.
	expectedIframeSandbox *string
	// allowedStyleProps, if non-nil, enforces that any surviving style attribute
	// only contains declarations whose property is in this set.
	allowedStyleProps map[string]bool
	// forbidImportantStyle asserts that !important never appears in style attrs.
	forbidImportantStyle bool
	// skipRoundTrip disables multi-generation Render->Parse mXSS checks.
	skipRoundTrip bool
}

var bodyContextNode = &html.Node{
	Type:     html.ElementNode,
	DataAtom: atom.Body,
	Data:     "body",
}

// tagURIAttributes maps each tag to the exact set of URI attributes governed by
// sanitize/uris.go and policies/urls.go.
var tagURIAttributes = map[string]map[string]bool{
	"a":          {"href": true, "ping": true},
	"area":       {"href": true, "ping": true},
	"audio":      {"src": true},
	"base":       {"href": true},
	"blockquote": {"cite": true},
	"button":     {"formaction": true},
	"del":        {"cite": true},
	"embed":      {"src": true},
	"form":       {"action": true},
	"iframe":     {"src": true, "longdesc": true},
	"img":        {"src": true, "srcset": true, "longdesc": true, "usemap": true},
	"input":      {"src": true, "formaction": true, "usemap": true},
	"ins":        {"cite": true},
	"link":       {"href": true, "imagesrcset": true},
	"object":     {"data": true, "codebase": true, "archive": true, "classid": true, "usemap": true},
	"q":          {"cite": true},
	"script":     {"src": true},
	"source":     {"src": true, "srcset": true},
	"track":      {"src": true},
	"video":      {"src": true, "poster": true},
	"body":       {"background": true},
	"table":      {"background": true},
	"td":         {"background": true},
	"th":         {"background": true},
	"tr":         {"background": true},
	"thead":      {"background": true},
	"tbody":      {"background": true},
	"tfoot":      {"background": true},
}

func mustBuildFuzz(b *sanitize.PolicyBuilder) *sanitize.Policy {
	p, err := b.Build()
	if err != nil {
		panic(fmt.Sprintf("failed to build fuzz policy: %v", err))
	}
	return p
}

// sanitizeChecked runs SanitizeInspect, verifies no I/O error or panic occurs,
// and verifies fail-closed behavior (if an internal sanitizer error occurs,
// the output must be strictly empty so partial/unsanitized HTML never leaks).
func sanitizeChecked(t *testing.T, p *sanitize.Policy, in string) string {
	t.Helper()
	var sb strings.Builder
	var inspectErr error
	err := p.SanitizeInspect(&sb, strings.NewReader(in), &sanitize.Inspector{
		OnError: func(msg string, e error) {
			inspectErr = fmt.Errorf("%s: %w", msg, e)
		},
	})
	if err != nil {
		t.Fatalf("unexpected I/O error for input %q: %v", in, err)
	}
	if inspectErr != nil && sb.Len() != 0 {
		t.Fatalf("sanitizer failed open! returned %q despite error %v for input %q", sb.String(), inspectErr, in)
	}
	return sb.String()
}

// verifySanitized runs the complete multi-layer security oracle against the
// sanitized output of policy builder b on rawInput.
func verifySanitized(t *testing.T, b *sanitize.PolicyBuilder, rawInput, sanitized string, opts oracleOptions) {
	t.Helper()

	spec := compilePolicySpec(b)

	// 1. Tokenizer-level verification on the raw serialized output.
	verifyTokens(t, spec, rawInput, sanitized, opts)

	// 2. Fragment parsing in <body> with scripting enabled AND disabled.
	for _, scripting := range []bool{true, false} {
		label := fmt.Sprintf("fragment(body,scripting=%v)", scripting)
		nodes, err := html.ParseFragmentWithOptions(
			strings.NewReader(sanitized),
			bodyContextNode,
			html.ParseOptionEnableScripting(scripting),
		)
		if err != nil {
			t.Fatalf("[%s] failed to parse sanitized output %q (from %q): %v", label, sanitized, rawInput, err)
		}
		for _, n := range nodes {
			verifySubtree(t, spec, label, rawInput, sanitized, n, opts)
		}

		// Multi-generation mXSS round-trip (simulates el.innerHTML = el.innerHTML).
		if !opts.skipRoundTrip {
			gen2 := renderNodes(t, nodes)
			verifyTokens(t, spec, rawInput, gen2, opts)
			for _, scripting2 := range []bool{true, false} {
				label2 := fmt.Sprintf("mxss-gen2(scripting=%v->%v)", scripting, scripting2)
				nodes2, err := html.ParseFragmentWithOptions(
					strings.NewReader(gen2),
					bodyContextNode,
					html.ParseOptionEnableScripting(scripting2),
				)
				if err != nil {
					t.Fatalf("[%s] failed to parse gen2 %q (from %q): %v", label2, gen2, rawInput, err)
				}
				for _, n2 := range nodes2 {
					verifySubtree(t, spec, label2, rawInput, gen2, n2, opts)
				}
			}
		}
	}

	// 3. Full HTML document parsing with scripting enabled AND disabled.
	fullDoc := "<!doctype html><html><head></head><body>" + sanitized + "</body></html>"
	for _, scripting := range []bool{true, false} {
		label := fmt.Sprintf("fulldoc(scripting=%v)", scripting)
		doc, err := html.ParseWithOptions(
			strings.NewReader(fullDoc),
			html.ParseOptionEnableScripting(scripting),
		)
		if err != nil {
			t.Fatalf("[%s] failed to parse full doc for %q (from %q): %v", label, sanitized, rawInput, err)
		}
		head, body := findHeadAndBody(doc)
		if head != nil && head.FirstChild != nil {
			t.Fatalf("[%s] sanitized output injected nodes into <head>!\ninput: %q\nsanitized: %q", label, rawInput, sanitized)
		}
		if body == nil {
			t.Fatalf("[%s] missing <body> in full document!\ninput: %q\nsanitized: %q", label, rawInput, sanitized)
		}
		for c := body.FirstChild; c != nil; c = c.NextSibling {
			verifySubtree(t, spec, label, rawInput, sanitized, c, opts)
		}
	}
}

// verifyHostContainerIsolation verifies that embedding sanitized output inside
// a host container (e.g., <div id="fuzz-host-boundary">...</div>) cannot break
// out of the container to inject sibling elements or scripts.
func verifyHostContainerIsolation(t *testing.T, b *sanitize.PolicyBuilder, rawInput, sanitized, containerTag string, opts oracleOptions) {
	t.Helper()
	spec := compilePolicySpec(b)

	const boundaryID = "fuzz-host-boundary"
	var wrapped string
	switch containerTag {
	case "td":
		wrapped = fmt.Sprintf(`<!doctype html><html><head></head><body><table><tbody><tr><td id="%s">%s</td></tr></tbody></table></body></html>`, boundaryID, sanitized)
	default:
		wrapped = fmt.Sprintf(`<!doctype html><html><head></head><body><%s id="%s">%s</%s></body></html>`, containerTag, boundaryID, sanitized, containerTag)
	}

	for _, scripting := range []bool{true, false} {
		label := fmt.Sprintf("host(%s,scripting=%v)", containerTag, scripting)
		doc, err := html.ParseWithOptions(
			strings.NewReader(wrapped),
			html.ParseOptionEnableScripting(scripting),
		)
		if err != nil {
			t.Fatalf("[%s] failed to parse wrapped doc: %v", label, err)
		}
		head, body := findHeadAndBody(doc)
		if head != nil && head.FirstChild != nil {
			t.Fatalf("[%s] host container breakout into <head>!\ninput: %q\nsanitized: %q", label, rawInput, sanitized)
		}
		if body == nil {
			t.Fatalf("[%s] missing <body>", label)
		}

		var boundary *html.Node
		for n := range body.Descendants() {
			if n.Type == html.ElementNode && getAttr(n, "id") == boundaryID {
				boundary = n
				break
			}
		}
		if boundary == nil {
			t.Fatalf("[%s] host boundary element was destroyed!\ninput: %q\nsanitized: %q", label, rawInput, sanitized)
		}

		// For block/div-like containers (div, section, article), no sibling
		// elements or trailing text nodes should escape outside the boundary
		// element inside <body>.
		if containerTag == "div" || containerTag == "section" || containerTag == "article" {
			if body.FirstChild != boundary || body.LastChild != boundary {
				t.Fatalf("[%s] container breakout detected! body has siblings outside #%s\ninput: %q\nsanitized: %q\nbody: %q",
					label, boundaryID, rawInput, sanitized, renderNode(t, body))
			}
		}

		// Every element inside <body> other than the wrapper scaffolding must
		// satisfy all security invariants.
		for c := boundary.FirstChild; c != nil; c = c.NextSibling {
			verifySubtree(t, spec, label, rawInput, sanitized, c, opts)
		}
		// Also verify no dangerous elements escaped anywhere in the document!
		for n := range doc.Descendants() {
			if n == doc || n == head || n == body || n == boundary {
				continue
			}
			if n.Type == html.DoctypeNode {
				continue
			}
			if n.Type == html.ElementNode {
				switch n.Data {
				case "html", "head", "body":
					continue
				}
				if containerTag == "td" && (n.Data == "table" || n.Data == "tbody" || n.Data == "tr") && isAncestor(n, boundary) {
					continue
				}
				verifyElementSecurity(t, spec, label+"[doc-scan]", rawInput, sanitized, n, opts)
			} else if n.Type == html.CommentNode || n.Type == html.RawNode || n.Type == html.ErrorNode {
				t.Fatalf("[%s] unexpected non-text/non-element node type %v (%q) in document!\ninput: %q\nsanitized: %q",
					label, n.Type, n.Data, rawInput, sanitized)
			}
		}
	}
}

type policySpec struct {
	allowedTags map[string]bool
	removedTags map[string]bool
	allowedAttr map[string]map[string]bool
	globalAttr  map[string]bool
	mustAttr    map[string]map[string]bool
}

func compilePolicySpec(b *sanitize.PolicyBuilder) *policySpec {
	s := &policySpec{
		allowedTags: make(map[string]bool),
		removedTags: make(map[string]bool),
		allowedAttr: make(map[string]map[string]bool),
		globalAttr:  make(map[string]bool),
		mustAttr:    make(map[string]map[string]bool),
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
			s.allowedAttr[tag] = make(map[string]bool)
		}
		for a := range attrs {
			s.allowedAttr[tag][a] = true
		}
	}
	for tag, attrs := range b.Must {
		if tag == sanitize.AllTags {
			continue
		}
		if !s.allowedTags[tag] || s.removedTags[tag] {
			continue
		}
		if s.allowedAttr[tag] == nil {
			s.allowedAttr[tag] = make(map[string]bool)
		}
		if s.mustAttr[tag] == nil {
			s.mustAttr[tag] = make(map[string]bool)
		}
		for a := range attrs {
			s.allowedAttr[tag][a] = true
			s.mustAttr[tag][a] = true
		}
	}
	if b.Style != nil {
		s.globalAttr["style"] = true
	}
	return s
}

func (s *policySpec) isTagAllowed(tag string) bool {
	if s.removedTags[tag] {
		return false
	}
	return s.allowedTags[tag]
}

func (s *policySpec) isAttrAllowed(tag, key string) bool {
	if s.globalAttr[key] {
		return true
	}
	if m := s.allowedAttr[tag]; m != nil && m[key] {
		return true
	}
	return false
}

func verifyTokens(t *testing.T, spec *policySpec, rawInput, htmlStr string, opts oracleOptions) {
	t.Helper()
	z := html.NewTokenizer(strings.NewReader(htmlStr))
	for {
		tt := z.Next()
		switch tt {
		case html.ErrorToken:
			if z.Err() == io.EOF {
				return
			}
			t.Fatalf("[tokenizer] unexpected error %v on %q (from %q)", z.Err(), htmlStr, rawInput)
		case html.TextToken:
			continue
		case html.CommentToken:
			t.Fatalf("[tokenizer] comment token survived: %q\ninput: %q\nsanitized: %q", string(z.Raw()), rawInput, htmlStr)
		case html.DoctypeToken:
			t.Fatalf("[tokenizer] doctype token survived: %q\ninput: %q\nsanitized: %q", string(z.Raw()), rawInput, htmlStr)
		case html.StartTagToken, html.SelfClosingTagToken, html.EndTagToken:
			tok := z.Token()
			tag := strings.ToLower(tok.Data)
			if opts.checkStrictTextOnly {
				t.Fatalf("[tokenizer] strict policy emitted tag token <%s>\ninput: %q\nsanitized: %q", tag, rawInput, htmlStr)
			}
			if !spec.isTagAllowed(tag) {
				t.Fatalf("[tokenizer] disallowed tag <%s> survived!\ninput: %q\nsanitized: %q", tag, rawInput, htmlStr)
			}
			if tt != html.EndTagToken {
				seen := make(map[string]bool, len(tok.Attr))
				for _, a := range tok.Attr {
					key := attrKey(a)
					verifyAttrSecurity(t, spec, "tokenizer", rawInput, htmlStr, tag, a, opts)
					if seen[key] {
						t.Fatalf("[tokenizer] duplicate attribute %q on <%s>\ninput: %q\nsanitized: %q", key, tag, rawInput, htmlStr)
					}
					seen[key] = true
				}
			}
		}
	}
}

func verifySubtree(t *testing.T, spec *policySpec, label, rawInput, sanitized string, root *html.Node, opts oracleOptions) {
	t.Helper()
	for n := range root.Descendants() {
		switch n.Type {
		case html.TextNode:
			continue
		case html.ElementNode:
			verifyElementSecurity(t, spec, label, rawInput, sanitized, n, opts)
		default:
			t.Fatalf("[%s] disallowed node type %v (data=%q) survived!\ninput: %q\nsanitized: %q",
				label, n.Type, n.Data, rawInput, sanitized)
		}
	}
}

func verifyElementSecurity(t *testing.T, spec *policySpec, label, rawInput, sanitized string, n *html.Node, opts oracleOptions) {
	t.Helper()
	tag := strings.ToLower(n.Data)

	if opts.checkStrictTextOnly {
		t.Fatalf("[%s] strict policy allowed element <%s>!\ninput: %q\nsanitized: %q", label, tag, rawInput, sanitized)
	}

	if n.Namespace != "" {
		t.Fatalf("[%s] foreign namespace element <%s> (namespace=%q) survived!\ninput: %q\nsanitized: %q",
			label, tag, n.Namespace, rawInput, sanitized)
	}

	if !spec.isTagAllowed(tag) {
		t.Fatalf("[%s] disallowed tag <%s> survived!\ninput: %q\nsanitized: %q", label, tag, rawInput, sanitized)
	}

	// Extra explicit check for script and dangerous tags unless policy explicitly allows them.
	if tag == "script" && !spec.isTagAllowed("script") {
		t.Fatalf("[%s] <script> tag survived!\ninput: %q\nsanitized: %q", label, rawInput, sanitized)
	}
	if _, risky := dangerousTags[tag]; risky && !spec.isTagAllowed(tag) {
		t.Fatalf("[%s] dangerous tag <%s> survived!\ninput: %q\nsanitized: %q", label, tag, rawInput, sanitized)
	}

	seen := make(map[string]bool, len(n.Attr))
	for _, a := range n.Attr {
		key := attrKey(a)
		if seen[key] {
			t.Fatalf("[%s] duplicate attribute %q on <%s>!\ninput: %q\nsanitized: %q", label, key, tag, rawInput, sanitized)
		}
		seen[key] = true
		verifyAttrSecurity(t, spec, label, rawInput, sanitized, tag, a, opts)
	}

	// Verify all Must attributes are present.
	if musts := spec.mustAttr[tag]; musts != nil {
		for req := range musts {
			if !seen[req] {
				t.Fatalf("[%s] tag <%s> missing mandatory Must attribute %q!\ninput: %q\nsanitized: %q",
					label, tag, req, rawInput, sanitized)
			}
		}
	}

	// Verify iframe sandbox enforcement when configured.
	if tag == "iframe" && opts.expectedIframeSandbox != nil {
		gotSandbox := getAttr(n, "sandbox")
		if !seen["sandbox"] || gotSandbox != *opts.expectedIframeSandbox {
			t.Fatalf("[%s] <iframe> sandbox mismatch: got present=%v val=%q, want %q!\ninput: %q\nsanitized: %q",
				label, seen["sandbox"], gotSandbox, *opts.expectedIframeSandbox, rawInput, sanitized)
		}
	}
}

func verifyAttrSecurity(t *testing.T, spec *policySpec, label, rawInput, sanitized, tag string, a html.Attribute, opts oracleOptions) {
	t.Helper()
	key := attrKey(a)
	lowerKey := strings.ToLower(strings.TrimSpace(key))
	lowerLocal := strings.ToLower(strings.TrimSpace(a.Key))

	// Check for event handlers ("on*") and known script-triggering attributes.
	if isEventHandlerAttr(lowerKey) || isEventHandlerAttr(lowerLocal) {
		if !spec.isAttrAllowed(tag, key) {
			t.Fatalf("[%s] event handler attribute %q=%q survived on <%s>!\ninput: %q\nsanitized: %q",
				label, key, a.Val, tag, rawInput, sanitized)
		}
		// Even if something weird happened, event handlers should never be allowed in our security fuzzers.
		t.Fatalf("[%s] event handler attribute %q=%q present on <%s>!\ninput: %q\nsanitized: %q",
			label, key, a.Val, tag, rawInput, sanitized)
	}

	if _, bad := dangerousEventAttrs[lowerKey]; bad && !spec.isAttrAllowed(tag, key) {
		t.Fatalf("[%s] dangerous attribute %q=%q survived on <%s>!\ninput: %q\nsanitized: %q",
			label, key, a.Val, tag, rawInput, sanitized)
	}

	if a.Namespace != "" && !spec.isAttrAllowed(tag, key) {
		t.Fatalf("[%s] namespaced attribute %q=%q survived on <%s>!\ninput: %q\nsanitized: %q",
			label, key, a.Val, tag, rawInput, sanitized)
	}

	if !spec.isAttrAllowed(tag, key) {
		t.Fatalf("[%s] disallowed attribute %q=%q survived on <%s>!\ninput: %q\nsanitized: %q",
			label, key, a.Val, tag, rawInput, sanitized)
	}

	// URI checks.
	if uriBearingAttrs[lowerKey] || uriBearingAttrs[lowerLocal] {
		if opts.checkNoURIs && tagURIAttributes[tag][lowerLocal] {
			t.Fatalf("[%s] URI attribute %q=%q survived when URIs should be blocked on <%s>!\ninput: %q\nsanitized: %q",
				label, key, a.Val, tag, rawInput, sanitized)
		}
		if tagURIAttributes[tag][lowerLocal] {
			if lowerLocal == "srcset" || lowerLocal == "imagesrcset" {
				verifySrcsetValue(t, label, rawInput, sanitized, tag, key, a.Val, opts)
			} else {
				verifyURIValue(t, label, rawInput, sanitized, tag, key, a.Val, opts)
			}
		} else {
			// Even on non-standard tag/attr combos, never allow javascript:/vbscript:/unsafe data: schemes.
			verifyNoDangerousScheme(t, label, rawInput, sanitized, tag, key, a.Val)
		}
	}

	// Style checks.
	if lowerLocal == "style" {
		verifyStyleValue(t, label, rawInput, sanitized, tag, a.Val, opts)
	}
}

func isEventHandlerAttr(name string) bool {
	cleaned := stripASCIIControlsAndSpace(name)
	if strings.HasPrefix(cleaned, "on") && len(cleaned) > 2 {
		return true
	}
	return false
}

func verifyNoDangerousScheme(t *testing.T, label, rawInput, sanitized, tag, attr, val string) {
	t.Helper()
	norm := strings.ToLower(stripASCIIControlsAndSpace(val))
	for _, badScheme := range dangerousSchemes {
		if strings.HasPrefix(norm, badScheme) {
			t.Fatalf("[%s] dangerous URI scheme %q survived in <%s %s=%q>!\ninput: %q\nsanitized: %q",
				label, badScheme, tag, attr, val, rawInput, sanitized)
		}
	}
}

func verifyURIValue(t *testing.T, label, rawInput, sanitized, tag, attr, val string, opts oracleOptions) {
	t.Helper()
	verifyNoDangerousScheme(t, label, rawInput, sanitized, tag, attr, val)
	norm := strings.ToLower(stripASCIIControlsAndSpace(val))
	if strings.HasPrefix(norm, "data:") {
		rest := norm[len("data:"):]
		mime := rest
		if idx := strings.IndexAny(rest, ";,"); idx >= 0 {
			mime = rest[:idx]
		}
		if !allowedSafeDataMIMEs[mime] {
			t.Fatalf("[%s] unsafe data URI MIME %q survived in <%s %s=%q>!\ninput: %q\nsanitized: %q",
				label, mime, tag, attr, val, rawInput, sanitized)
		}
	}
	if !opts.allowRelative {
		if !strings.Contains(norm, ":") || strings.HasPrefix(norm, "//") || strings.HasPrefix(norm, "/") {
			t.Fatalf("[%s] relative URI survived when BlockRelative=true in <%s %s=%q>!\ninput: %q\nsanitized: %q",
				label, tag, attr, val, rawInput, sanitized)
		}
	}
}

func verifySrcsetValue(t *testing.T, label, rawInput, sanitized, tag, attr, val string, opts oracleOptions) {
	t.Helper()
	for _, entry := range strings.Split(val, ",") {
		fields := strings.Fields(strings.TrimSpace(entry))
		if len(fields) == 0 {
			continue
		}
		verifyURIValue(t, label+"[srcset]", rawInput, sanitized, tag, attr, fields[0], opts)
	}
}

func verifyStyleValue(t *testing.T, label, rawInput, sanitized, tag, val string, opts oracleOptions) {
	t.Helper()
	norm := strings.ToLower(stripASCIIControlsAndSpace(val))
	for _, forbidden := range []string{
		"javascript:",
		"vbscript:",
		"expression(",
		"-moz-binding",
		"behavior:",
		"@import",
		"data:text/html",
		"data:image/svg",
	} {
		if strings.Contains(norm, forbidden) {
			t.Fatalf("[%s] dangerous CSS construct %q survived in <%s style=%q>!\ninput: %q\nsanitized: %q",
				label, forbidden, tag, val, rawInput, sanitized)
		}
	}
	if opts.forbidImportantStyle && strings.Contains(norm, "!important") {
		t.Fatalf("[%s] forbidden !important survived in <%s style=%q>!\ninput: %q\nsanitized: %q",
			label, tag, val, rawInput, sanitized)
	}
	if opts.allowedStyleProps != nil {
		for _, decl := range strings.Split(val, ";") {
			decl = strings.TrimSpace(decl)
			if decl == "" {
				continue
			}
			prop, _, ok := strings.Cut(decl, ":")
			if !ok {
				t.Fatalf("[%s] malformed CSS declaration %q survived in <%s style=%q>!\ninput: %q\nsanitized: %q",
					label, decl, tag, val, rawInput, sanitized)
			}
			prop = strings.ToLower(strings.TrimSpace(prop))
			if !opts.allowedStyleProps[prop] {
				t.Fatalf("[%s] disallowed CSS property %q survived in <%s style=%q>!\ninput: %q\nsanitized: %q",
					label, prop, tag, val, rawInput, sanitized)
			}
		}
	}
}

func stripASCIIControlsAndSpace(s string) string {
	var sb strings.Builder
	sb.Grow(len(s))
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b <= 0x20 || b == 0x7f {
			continue
		}
		sb.WriteByte(b)
	}
	return sb.String()
}

func attrKey(a html.Attribute) string {
	if a.Namespace != "" {
		return a.Namespace + ":" + a.Key
	}
	return a.Key
}

func getAttr(n *html.Node, key string) string {
	for _, a := range n.Attr {
		if a.Namespace == "" && a.Key == key {
			return a.Val
		}
	}
	return ""
}

func findHeadAndBody(doc *html.Node) (head, body *html.Node) {
	for n := range doc.Descendants() {
		if n.Type == html.ElementNode {
			switch n.Data {
			case "head":
				if head == nil {
					head = n
				}
			case "body":
				if body == nil {
					body = n
				}
			}
		}
	}
	return head, body
}

func isAncestor(anc, target *html.Node) bool {
	for p := target.Parent; p != nil; p = p.Parent {
		if p == anc {
			return true
		}
	}
	return false
}

func renderNodes(t *testing.T, nodes []*html.Node) string {
	t.Helper()
	var sb strings.Builder
	for _, n := range nodes {
		if err := html.Render(&sb, n); err != nil {
			t.Fatalf("failed to render node: %v", err)
		}
	}
	return sb.String()
}

func renderNode(t *testing.T, n *html.Node) string {
	t.Helper()
	var sb strings.Builder
	if err := html.Render(&sb, n); err != nil {
		t.Fatalf("failed to render node: %v", err)
	}
	return sb.String()
}
