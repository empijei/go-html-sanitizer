package fuzzers

import (
	"maps"
	"strings"
	"testing"

	"github.com/empijei/go-html-sanitizer/match"
	"github.com/empijei/go-html-sanitizer/policies"
	"github.com/empijei/go-html-sanitizer/sanitize"
)

// byteStream consumes fuzzer bytes deterministically to guide grammar generation.
type byteStream struct {
	data []byte
	pos  int
}

func (b *byteStream) next() byte {
	if b.pos >= len(b.data) {
		return 0
	}
	v := b.data[b.pos]
	b.pos++
	return v
}

func (b *byteStream) pick(n int) int {
	if n <= 1 {
		return 0
	}
	return int(b.next()) % n
}

func (b *byteStream) remaining() int {
	return len(b.data) - b.pos
}

func (b *byteStream) takeSlice(maxLen int) string {
	if b.remaining() == 0 || maxLen <= 0 {
		return ""
	}
	n := int(b.next())%maxLen + 1
	if n > b.remaining() {
		n = b.remaining()
	}
	s := string(b.data[b.pos : b.pos+n])
	b.pos += n
	return s
}

var grammarTags = []string{
	// Allowed UGC tags
	"a", "b", "i", "u", "p", "div", "span", "img", "br", "h1", "code", "pre",
	"table", "tbody", "thead", "tfoot", "tr", "td", "th", "caption",
	"ul", "ol", "li", "blockquote", "q", "del", "ins", "details", "summary",
	"map", "area", "figure", "figcaption",
	// Dangerous / script / active tags
	"script", "style", "iframe", "frame", "frameset", "object", "embed",
	"applet", "base", "meta", "link", "form", "input", "button", "textarea",
	"select", "option", "noscript", "noembed", "noframes", "xmp", "plaintext",
	"template", "title", "portal", "marquee", "audio", "video", "source",
	// Foreign content / namespace-switching tags
	"svg", "math", "mtext", "mglyph", "malignmark", "annotation-xml",
	"foreignObject", "desc", "animate", "set", "use", "image", "path",
	"handler", "listener",
	// Document structure tags
	"html", "head", "body",
}

var grammarAttrNames = []string{
	// Safe / UGC attributes
	"href", "src", "srcset", "alt", "title", "id", "dir", "lang", "rel",
	"target", "cite", "crossorigin", "name", "usemap", "shape", "coords",
	"open", "colspan", "rowspan", "align", "width", "height", "style",
	// Event handlers (standard & obscure)
	"onclick", "onerror", "onload", "onmouseover", "onfocus", "onblur",
	"onanimationstart", "ontoggle", "onpointerenter", "onbegin", "onend",
	"onstart", "onpageshow", "oninput", "onsubmit", "OnErRoR", "ONCLICK",
	"oncontentvisibilityautostatechange",
	// Dangerous / namespace / active attributes
	"xlink:href", "xml:base", "xmlns", "srcdoc", "formaction", "action",
	"ping", "data", "codebase", "background", "poster", "sandbox",
	"autofocus", "attributeName", "to", "from", "values", "dynsrc", "lowsrc",
}

var grammarAttrValues = []string{
	`alert(1)`,
	`javascript:alert(1)`,
	`JaVaScRiPt:alert(1)`,
	`&#106;avascript:alert(1)`,
	"java\tscript:alert(1)",
	" \n\r javascript:alert(1)",
	`vbscript:msgbox(1)`,
	`data:text/html,<script>alert(1)</script>`,
	`data:image/svg+xml,<svg onload=alert(1)>`,
	`data:image/svg+xml;base64,PHN2ZyBvbmxvYWQ9YWxlcnQoMSk+`,
	`data:image/png;base64,iVBORw0KGgo=`,
	`https://example.com/safe`,
	`https://example.com/a.png 1x, javascript:alert(1) 2x`,
	`/relative/path`,
	`</script><script>alert(1)</script>`,
	`</style><img src=x onerror=alert(1)>`,
	`</noscript><img src=x onerror=alert(1)>`,
	`--><img src=x onerror=alert(1)>`,
	`--&gt;&lt;img src=1 onerror=alert(1)&gt;`,
	`color: red; background: url(javascript:alert(1))`,
	`width: expression(alert(1))`,
	`allow-scripts allow-same-origin`,
	`x`,
	``,
}

var grammarSeparators = []string{
	" ", "/", "\t", "\n", "\r", "\f", "  ",
}

var grammarQuotePairs = [][2]string{
	{`"`, `"`},
	{`'`, `'`},
	{``, ``},
	{"`", "`"},
	{`"`, ``}, // intentionally unclosed quote
}

var grammarTextFragments = []string{
	`hello`,
	`<script>alert(1)</script>`,
	`<img src=x onerror=alert(1)>`,
	`</style><img src=x onerror=alert(1)>`,
	`</noscript><svg onload=alert(1)>`,
	`</svg><script>alert(1)</script>`,
	`</math><img src=x onerror=alert(1)>`,
	`</div><script>alert(1)</script>`,
	`<!--`,
	`-->`,
	`--!>`,
	`<![CDATA[`,
	`]]>`,
	`<?xml version="1.0"?>`,
	`<!DOCTYPE html>`,
}

// buildAdversarialHTML synthesizes a structured, adversarially nested HTML
// document from a fuzzer byte stream. It intentionally exercises foreign
// content nesting, unbalanced/mismatched tags, duplicate attributes, comments,
// CDATA, event handlers, and URI/CSS smuggling.
func buildAdversarialHTML(data []byte) string {
	bs := &byteStream{data: data}
	var sb strings.Builder
	var openStack []string

	// Limit total ops to keep fuzzing throughput high while still allowing deep trees.
	maxOps := 1 + bs.pick(24)
	for op := 0; op < maxOps && bs.remaining() > 0; op++ {
		action := bs.pick(9)
		switch action {
		case 0, 1, 2: // Open tag with 0..4 attributes (possibly duplicate)
			tag := grammarTags[bs.pick(len(grammarTags))]
			sb.WriteByte('<')
			sb.WriteString(caseMutate(tag, bs.next()))

			numAttrs := bs.pick(5)
			var lastAttr string
			for a := 0; a < numAttrs; a++ {
				sep := grammarSeparators[bs.pick(len(grammarSeparators))]
				sb.WriteString(sep)
				var attrName string
				// 25% chance to emit a duplicate attribute name
				if lastAttr != "" && bs.pick(4) == 0 {
					attrName = lastAttr
				} else {
					attrName = grammarAttrNames[bs.pick(len(grammarAttrNames))]
				}
				lastAttr = attrName
				sb.WriteString(attrName)
				if bs.pick(6) != 0 { // occasionally valueless boolean attribute
					sb.WriteByte('=')
					q := grammarQuotePairs[bs.pick(len(grammarQuotePairs))]
					sb.WriteString(q[0])
					if bs.pick(4) == 0 {
						sb.WriteString(bs.takeSlice(20))
					} else {
						sb.WriteString(grammarAttrValues[bs.pick(len(grammarAttrValues))])
					}
					sb.WriteString(q[1])
				}
			}
			if bs.pick(5) == 0 {
				sb.WriteString("/>")
			} else {
				sb.WriteByte('>')
				if len(openStack) < 16 {
					openStack = append(openStack, tag)
				}
			}

		case 3: // Close a tag from openStack (balanced or out-of-order)
			if len(openStack) > 0 {
				idx := bs.pick(len(openStack))
				tag := openStack[idx]
				openStack = append(openStack[:idx], openStack[idx+1:]...)
				sb.WriteString("</")
				sb.WriteString(tag)
				sb.WriteByte('>')
			}

		case 4: // Orphaned closing tag (container breakout / misnesting)
			tag := grammarTags[bs.pick(len(grammarTags))]
			sb.WriteString("</")
			sb.WriteString(tag)
			sb.WriteByte('>')

		case 5: // Comment (well-formed, malformed, or abrupt)
			switch bs.pick(4) {
			case 0:
				sb.WriteString("<!--")
				sb.WriteString(grammarTextFragments[bs.pick(len(grammarTextFragments))])
				sb.WriteString("-->")
			case 1:
				sb.WriteString("<!-->")
			case 2:
				sb.WriteString("<!--")
				sb.WriteString(grammarTextFragments[bs.pick(len(grammarTextFragments))])
				sb.WriteString("--!>")
			case 3:
				sb.WriteString("<!--")
				sb.WriteString(bs.takeSlice(16))
			}

		case 6: // CDATA or processing instruction or doctype
			switch bs.pick(3) {
			case 0:
				sb.WriteString("<![CDATA[")
				sb.WriteString(grammarTextFragments[bs.pick(len(grammarTextFragments))])
				sb.WriteString("]]>")
			case 1:
				sb.WriteString("<?")
				sb.WriteString(bs.takeSlice(12))
				sb.WriteString("?>")
			case 2:
				sb.WriteString("<!DOCTYPE html>")
			}

		case 7: // Adversarial text fragment
			sb.WriteString(grammarTextFragments[bs.pick(len(grammarTextFragments))])

		case 8: // Raw fuzz bytes for unexpected tokenizer states
			sb.WriteString(bs.takeSlice(24))
		}
	}

	// Occasionally close remaining open tags.
	for i := len(openStack) - 1; i >= 0; i-- {
		if bs.pick(2) == 0 {
			sb.WriteString("</")
			sb.WriteString(openStack[i])
			sb.WriteByte('>')
		}
	}
	return sb.String()
}

func caseMutate(s string, mask byte) string {
	if mask%3 == 0 {
		return s
	}
	if mask%3 == 1 {
		return strings.ToUpper(s)
	}
	var sb strings.Builder
	sb.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (mask>>(uint(i)%8))&1 == 1 && c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		sb.WriteByte(c)
	}
	return sb.String()
}

var grammarRichPolicy, grammarRichSandbox = func() (*sanitize.Policy, string) {
	p := policies.UserGeneratedContent()
	// Also allow sandboxed iframe (without allow-scripts!) and strict style attributes.
	p.Allow["iframe"] = map[sanitize.AttributeName]sanitize.AttributeFilter{
		"src":     nil,
		"sandbox": nil,
		"width":   match.Integer().Matcher(),
		"height":  match.Integer().Matcher(),
	}
	policies.AddIFrameSandbox(p, policies.SandboxAllowForms)

	// Clone the global attributes map so we don't mutate policies.AllowGlobalStandard.
	globalAttrs := maps.Clone(p.Allow[sanitize.AllTags])
	globalAttrs["style"] = nil
	p.Allow[sanitize.AllTags] = globalAttrs
	safeColor := match.WordsToLower("red", "green", "blue", "black", "white").Matcher()
	safeSize := match.Combine(match.IntegerBetween(8, 72), match.Exact("px")).Matcher()
	p.ModifyAttributes.Add(sanitize.Modifier{
		sanitize.AllTags: {
			sanitize.StyleAttribute(func(_ sanitize.TagName, st sanitize.StyleToken) bool {
				if st.Important {
					return false
				}
				switch st.Property {
				case "color":
					return safeColor(st.Expression)
				case "font-size":
					return safeSize(st.Expression)
				}
				return false
			}),
		},
	})
	return p, string(policies.SandboxAllowForms)
}()

// FuzzGrammarGuidedHTML uses a structure-aware grammar generator driven by the
// fuzzer byte stream to synthesize deeply nested, multi-namespace, adversarial
// HTML documents and verifies UserGeneratedContent, Strict, and a rich custom
// policy (with sandboxed iframes and strict CSS allowlisting).
func FuzzGrammarGuidedHTML(f *testing.F) {
	// Seed byte streams that exercise diverse grammar paths.
	f.Add([]byte{10, 0, 42, 3, 25, 0, 1, 26, 0, 10, 0, 43, 2, 1, 0, 15, 5, 0, 3, 0})
	f.Add([]byte{16, 1, 56, 2, 30, 0, 1, 35, 1, 0, 57, 1, 14, 0, 15, 0, 34, 1, 3, 2})
	f.Add([]byte{12, 0, 50, 1, 0, 0, 14, 7, 4, 3, 0, 4, 5, 6, 0, 1, 8, 60, 115, 99, 114, 105, 112, 116, 62})
	f.Add([]byte{20, 0, 34, 3, 22, 0, 19, 22, 0, 20, 0, 1, 0, 12, 2, 1, 0, 7, 1, 4, 2})
	f.Add([]byte{18, 0, 35, 3, 1, 0, 11, 51, 0, 21, 51, 0, 21, 0, 33, 2, 23, 0, 0, 3})

	ugcOpts := oracleOptions{
		allowRelative: true,
	}
	strictOpts := oracleOptions{
		checkStrictTextOnly: true,
		checkNoURIs:         true,
	}
	richOpts := oracleOptions{
		allowRelative:         true,
		expectedIframeSandbox: &grammarRichSandbox,
		allowedStyleProps:     map[string]bool{"color": true, "font-size": true},
		forbidImportantStyle:  true,
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		doc := buildAdversarialHTML(data)

		// 1. UserGeneratedContent policy
		ugcOut := sanitizeChecked(t, ugcPolicy, doc)
		verifySanitized(t, ugcPolicy, doc, ugcOut, ugcOpts)
		verifyHostContainerIsolation(t, ugcPolicy, doc, ugcOut, "div", ugcOpts)
		verifyUGCHardeningAttrs(t, doc, ugcOut)

		// 2. Strict policy
		strictOut := sanitizeChecked(t, strictPolicy, doc)
		verifySanitized(t, strictPolicy, doc, strictOut, strictOpts)

		// 3. Rich custom policy (sandboxed iframe + strict style allowlist)
		richOut := sanitizeChecked(t, grammarRichPolicy, doc)
		verifySanitized(t, grammarRichPolicy, doc, richOut, richOpts)
		verifyHostContainerIsolation(t, grammarRichPolicy, doc, richOut, "div", richOpts)
	})
}
