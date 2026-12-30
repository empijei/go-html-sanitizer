package sanitize_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/empijei/go-html-sanitizer/policies"
	"github.com/empijei/go-html-sanitizer/sanitize"
	"github.com/empijei/tst"
	"golang.org/x/net/html"
)

func TestPolicy_Sanitize(t *testing.T) {
	tst.Go(t)

	t.Run("null byte", func(t *testing.T) {
		p := &sanitize.Policy{}
		got := p.SanitizeString("\x00 ")
		tst.Is(` `, got, t)
	})
	t.Run("empty allow", func(t *testing.T) {
		p := &sanitize.Policy{}
		got := p.SanitizeString(`prefix <a href="javascript:void(0)">link text</a> suffix<!--comment-->`)
		tst.Is(`prefix link text suffix`, got, t)
	})

	t.Run("all are allowed", func(t *testing.T) {
		p := &sanitize.Policy{
			Allow: map[sanitize.TagName]map[sanitize.AttributeName]sanitize.AttributeFilter{
				"b": nil,
				"u": nil,
			},
		}
		got := p.SanitizeString(`normal text <b>bold text</b> <u>underlined</u>`)
		tst.Is(`normal text <b>bold text</b> <u>underlined</u>`, got, t)
	})
	t.Run("allow harmless", func(t *testing.T) {
		p := &sanitize.Policy{
			Allow: map[sanitize.TagName]map[sanitize.AttributeName]sanitize.AttributeFilter{
				"b": nil,
			},
		}
		got := p.SanitizeString(`normal text <b>bold text</b> <div>not allowed</div>`)
		tst.Is(`normal text <b>bold text</b> not allowed`, got, t)
	})
	t.Run("allow global", func(t *testing.T) {
		p := &sanitize.Policy{
			Allow: map[sanitize.TagName]map[sanitize.AttributeName]sanitize.AttributeFilter{
				"span": nil,
				sanitize.AllTags: {
					"lang": func(attrValue string) (keep bool) { return len(attrValue) >= 2 },
				},
			},
		}
		got := p.SanitizeString(`normal text <span lang="en">english text</span> <span lang="">bad lang</span>`)
		tst.Is(`normal text <span lang="en">english text</span> <span>bad lang</span>`, got, t)
	})

	t.Run("remove", func(t *testing.T) {
		p := &sanitize.Policy{
			Allow: map[sanitize.TagName]map[sanitize.AttributeName]sanitize.AttributeFilter{
				"b": nil,
			},
			Remove: map[sanitize.TagName]string{
				"b": "REMOVED",
			},
		}
		got := p.SanitizeString(`normal text <b>bold text</b> <div>not allowed</div>`)
		tst.Is(`normal text REMOVED not allowed`, got, t)
	})

	t.Run("add attribute", func(t *testing.T) {
		p := &sanitize.Policy{
			Allow: map[sanitize.TagName]map[sanitize.AttributeName]sanitize.AttributeFilter{
				"a": {"href": nil, "rel": nil},
			},
			URIs: policies.NewURIs(),
			ModifyAttributes: map[sanitize.TagName][]sanitize.AttributeModifier{
				"a": {func(_ string, attrs *[]html.Attribute) {
					sanitize.SetAttribute(attrs, "rel", "nofollow")
				}},
			},
		}
		got := p.SanitizeString(`prefix <a href="/foo">link text</a> suffix`)
		tst.Is(`prefix <a href="/foo" rel="nofollow">link text</a> suffix`, got, t)

		// Existing user-supplied attribute must not shadow SetAttribute.
		got = p.SanitizeString(`prefix <a href="/foo" rel="opener">link text</a> suffix`)
		tst.Is(`prefix <a href="/foo" rel="nofollow">link text</a> suffix`, got, t)
	})

	t.Run("must after filter", func(t *testing.T) {
		p := &sanitize.Policy{
			Allow: map[sanitize.TagName]map[sanitize.AttributeName]sanitize.AttributeFilter{
				"a": nil,
			},
			Must: map[sanitize.TagName]map[sanitize.AttributeName]sanitize.AttributeFilter{
				"a": {"href": nil},
			},
			URIs: policies.NewURIs(),
		}
		got := p.SanitizeString(`prefix <a href="javascript:foo()">link text</a> suffix`)
		tst.Is(`prefix link text suffix`, got, t)
	})

	t.Run("must before filter", func(t *testing.T) {
		p := &sanitize.Policy{
			Allow: map[sanitize.TagName]map[sanitize.AttributeName]sanitize.AttributeFilter{
				"a": nil,
			},
			Must: map[sanitize.TagName]map[sanitize.AttributeName]sanitize.AttributeFilter{
				"a": {"href": nil},
			},
			URIs: policies.NewURIs(),
		}
		got := p.SanitizeString(`prefix <a>link text</a> suffix`)
		tst.Is(`prefix link text suffix`, got, t)
	})

	t.Run("must yes", func(t *testing.T) {
		p := &sanitize.Policy{
			Allow: map[sanitize.TagName]map[sanitize.AttributeName]sanitize.AttributeFilter{
				"a": nil,
			},
			Must: map[sanitize.TagName]map[sanitize.AttributeName]sanitize.AttributeFilter{
				"a": {"href": nil},
			},
			URIs: policies.NewURIs(),
		}
		got := p.SanitizeString(`prefix <a href="https://foo.bar">link text</a> suffix`)
		tst.Is(`prefix <a href="https://foo.bar">link text</a> suffix`, got, t)
	})

	t.Run("must does not implicitly allow tag", func(t *testing.T) {
		p := &sanitize.Policy{
			Must: sanitize.Filter{
				"a": {"href": nil},
			},
			URIs: policies.NewURIs(),
		}
		got := p.SanitizeString(`prefix <a href="https://foo.bar">link text</a> suffix`)
		tst.Is(`prefix link text suffix`, got, t)
	})

	t.Run("styles", func(t *testing.T) {
		p := &sanitize.Policy{
			Allow: sanitize.Filter{
				"b":              nil,
				"u":              nil,
				sanitize.AllTags: {"style": nil},
			},
			ModifyAttributes: sanitize.Modifier{
				sanitize.AllTags: {
					sanitize.StyleAttribute(func(tag sanitize.TagName, style sanitize.StyleToken) (keep bool) {
						switch tag {
						case "u", "i":
							return style.Property == "color"
						}
						return false
					}),
				},
			},
		}
		got := p.SanitizeString(`<b style="color:red">text</b><u style="color:blue">text</u>`)
		tst.Is(`<b>text</b><u style="color: blue">text</u>`, got, t)
	})

	t.Run("styles example", func(t *testing.T) {
		p := &sanitize.Policy{
			Allow: map[sanitize.TagName]map[sanitize.AttributeName]sanitize.AttributeFilter{
				"b":              nil,
				"u":              nil,
				sanitize.AllTags: {"style": nil}, // "style" must be allowed for this to work.
				// [...] Rest of the policy
			},
			ModifyAttributes: map[sanitize.TagName][]sanitize.AttributeModifier{
				sanitize.AllTags: {
					sanitize.StyleAttribute(func(tag sanitize.TagName, style sanitize.StyleToken) (keep bool) {
						switch tag {
						case "u", "b":
							// Allow "color" and "font-size" on tag "u" and "b".
							switch style.Property {
							case "color", "font-size":
								return true
							}
						}
						return false
					}),
				},
			},
		}
		got := p.SanitizeString(`<b style="color:red">text</b><u style="color:blue">text</u>`)
		tst.Is(`<b style="color: red">text</b><u style="color: blue">text</u>`, got, t)
	})

	t.Run("duplicate style attributes cannot bypass StyleAttribute", func(t *testing.T) {
		p := &sanitize.Policy{
			Allow: sanitize.Filter{
				"b":              nil,
				"u":              nil,
				sanitize.AllTags: {"style": nil},
			},
			ModifyAttributes: sanitize.Modifier{
				sanitize.AllTags: {
					sanitize.StyleAttribute(func(_ sanitize.TagName, style sanitize.StyleToken) bool {
						return style.Property == "color"
					}),
				},
			},
		}
		got := p.SanitizeString(`<b style="position: fixed" style="color: red">text</b>`)
		tst.Is(`<b>text</b>`, got, t)

		got = p.SanitizeString(`<u style="color: blue; position: fixed" style="position: absolute">text</u>`)
		tst.Is(`<u style="color: blue">text</u>`, got, t)
	})

	t.Run("foreign content namespace isolation", func(t *testing.T) {
		p := &sanitize.Policy{
			Allow: sanitize.Filter{
				"p":      nil,
				"br":     nil,
				"a":      {"href": nil},
				"iframe": {"src": nil},
			},
			URIs: policies.NewURIs(),
		}
		// Void element with children inside <svg> must not cause html.Render to fail and wipe output.
		got := p.SanitizeString(`<p>before</p><svg><br>inside</br></svg><p>after</p>`)
		tst.Is(`<p>before</p><p>after</p>`, got, t)

		// Foreign elements sharing HTML tag names must not be promoted into HTML.
		got = p.SanitizeString(`<p>ok</p><svg><a href="https://example.com">link</a></svg><math><mtext><p>math</p></mtext></math>`)
		tst.Is(`<p>ok</p>`, got, t)

		// Nested SVG iframe must not survive into HTML.
		got = p.SanitizeString(`<svg><iframe src="https://example.com"><iframe src="https://example.com"></iframe><p>breakout</p></iframe></svg><p>safe</p>`)
		tst.Is(`<p>safe</p>`, got, t)
	})

	t.Run("allowed literal-child rawtext elements strip children and never emit plaintext", func(t *testing.T) {
		p := &sanitize.Policy{
			Allow: sanitize.Filter{
				"iframe":    {"src": nil},
				"noscript":  nil,
				"noembed":   nil,
				"noframes":  nil,
				"script":    nil,
				"style":     nil,
				"xmp":       nil,
				"plaintext": nil,
				"p":         nil,
			},
			URIs: policies.NewURIs(),
		}
		tst.Is(`<iframe src="https://example.com"></iframe>`, p.SanitizeString(`<iframe src="https://example.com"><b>fallback</b></iframe>`), t)
		tst.Is(`<noscript></noscript>`, p.SanitizeString(`<noscript><img src=x onerror=alert(1)></noscript>`), t)
		tst.Is(`<noembed></noembed>`, p.SanitizeString(`<noembed><img src=x></noembed>`), t)
		tst.Is(`<noframes></noframes>`, p.SanitizeString(`<noframes><img src=x></noframes>`), t)
		tst.Is(`<script></script>`, p.SanitizeString(`<script>alert(1)</script>`), t)
		tst.Is(`<style></style>`, p.SanitizeString(`<style>body{display:none}</style>`), t)
		tst.Is(`<xmp></xmp>`, p.SanitizeString(`<xmp><img src=x></xmp>`), t)
		// <plaintext> is never emitted unclosed; its text is HTML-escaped.
		tst.Is(`<p>before</p>&lt;b&gt;after&lt;/b&gt;`, p.SanitizeString(`<p>before</p><plaintext><b>after</b>`), t)
	})

	t.Run("Policy.Style filters style without Allow style entry", func(t *testing.T) {
		p := &sanitize.Policy{
			Allow: sanitize.Filter{
				"span": nil,
				"b":    nil,
			},
			Style: func(_ sanitize.TagName, tok sanitize.StyleToken) bool {
				if tok.Important {
					return false
				}
				return tok.Property == "color" && (tok.Expression == "red" || tok.Expression == "blue")
			},
		}
		tst.Is(`<span style="color: red">ok</span>`, p.SanitizeString(`<span style="color: red; position: fixed">ok</span>`), t)
		tst.Is(`<b>drop</b>`, p.SanitizeString(`<b style="color: green">drop</b>`), t)
		tst.Is(`<span>drop</span>`, p.SanitizeString(`<span style="color: red !important">drop</span>`), t)
		// StyleAttribute(nil) must strip style without panicking.
		pNilStyle := &sanitize.Policy{
			Allow: sanitize.Filter{
				"span":           nil,
				sanitize.AllTags: {"style": nil},
			},
			ModifyAttributes: sanitize.Modifier{
				sanitize.AllTags: {sanitize.StyleAttribute(nil)},
			},
		}
		tst.Is(`<span>safe</span>`, pNilStyle.SanitizeString(`<span style="color: red">safe</span>`), t)
	})

	t.Run("MaxDepth fails closed on deeply nested DOM", func(t *testing.T) {
		p := &sanitize.Policy{
			Allow:    sanitize.Filter{"div": nil},
			MaxDepth: 5,
		}
		okHTML := strings.Repeat("<div>", 5) + "ok" + strings.Repeat("</div>", 5)
		tst.Is(okHTML, p.SanitizeString(okHTML), t)

		tooDeep := strings.Repeat("<div>", 6) + "boom" + strings.Repeat("</div>", 6)
		var gotMsg string
		var gotErr error
		var out bytes.Buffer
		err := p.SanitizeInspect(&out, strings.NewReader(tooDeep), func(msg string, e error) {
			gotMsg = msg
			gotErr = e
		})
		tst.No(err, t)
		tst.Is("", out.String(), t)
		tst.Is("sanitize", gotMsg, t)
		tst.Be(gotErr != nil, t)
	})

	t.Run("Policy.Clone deep copies mutable maps and slices", func(t *testing.T) {
		var nilP *sanitize.Policy
		tst.Be(nilP.Clone() == nil, t)

		orig := &sanitize.Policy{
			Allow: sanitize.Filter{
				"a": {"href": nil},
			},
			Must: sanitize.Filter{
				"a": {"href": nil},
			},
			ModifyAttributes: sanitize.Modifier{
				"a": {func(_ string, attrs *[]html.Attribute) {
					sanitize.SetAttribute(attrs, "rel", "nofollow")
				}},
			},
			Remove:   map[sanitize.TagName]string{"script": ""},
			URIs:     policies.NewURIs(),
			MaxDepth: 64,
		}
		cp := orig.Clone()
		cp.Allow["a"]["rel"] = nil
		cp.Allow["b"] = nil
		delete(cp.Must, "a")
		cp.Remove["div"] = ""
		cp.ModifyAttributes["a"] = append(cp.ModifyAttributes["a"], func(_ string, attrs *[]html.Attribute) {
			sanitize.SetAttribute(attrs, "target", "_blank")
		})

		tst.Be(orig.Allow["b"] == nil, t)
		_, origHasRel := orig.Allow["a"]["rel"]
		tst.Is(false, origHasRel, t)
		_, origHasMustA := orig.Must["a"]
		tst.Is(true, origHasMustA, t)
		_, origHasRemoveDiv := orig.Remove["div"]
		tst.Is(false, origHasRemoveDiv, t)
		tst.Is(1, len(orig.ModifyAttributes["a"]), t)
		tst.Is(64, cp.MaxDepth, t)
	})

	t.Run("SetAttribute handles namespaces and duplicates", func(t *testing.T) {
		sanitize.SetAttribute(nil, "a", "b") // must not panic
		attrs := []html.Attribute{
			{Key: "rel", Val: "opener"},
			{Key: "href", Val: "/x"},
			{Key: "rel", Val: "dup"},
		}
		sanitize.SetAttribute(&attrs, "rel", "nofollow")
		tst.Is([]html.Attribute{
			{Key: "rel", Val: "nofollow"},
			{Key: "href", Val: "/x"},
		}, attrs, t)

		sanitize.SetAttribute(&attrs, "xlink:href", "https://example.com")
		tst.Is(html.Attribute{Namespace: "xlink", Key: "href", Val: "https://example.com"}, attrs[len(attrs)-1], t)

		// Must also replace HTML-namespace attributes whose Key contains ":" (as parsed by x/net/html).
		htmlAttrs := []html.Attribute{
			{Namespace: "", Key: "xlink:href", Val: "evil"},
		}
		sanitize.SetAttribute(&htmlAttrs, "xlink:href", "https://safe.example")
		tst.Is([]html.Attribute{{Namespace: "", Key: "xlink:href", Val: "https://safe.example"}}, htmlAttrs, t)
	})

	t.Run("explicit Remove replacement works for foreign root tags", func(t *testing.T) {
		p := &sanitize.Policy{
			Allow:  sanitize.Filter{"p": nil},
			Remove: map[sanitize.TagName]string{"svg": "[svg]"},
		}
		got := p.SanitizeString(`<p>a</p><svg><br>x</br></svg><p>b</p>`)
		tst.Is(`<p>a</p>[svg]<p>b</p>`, got, t)
	})
}

func TestPolicy_ModifierAdd(t *testing.T) {
	tst.Go(t)
	p := &sanitize.Policy{
		Allow: map[sanitize.TagName]map[sanitize.AttributeName]sanitize.AttributeFilter{
			"b": {"class": nil, "id": nil},
		},
		ModifyAttributes: map[sanitize.TagName][]sanitize.AttributeModifier{
			"b": {func(_ string, attrs *[]html.Attribute) {
				*attrs = append(*attrs, html.Attribute{Key: "class", Val: "bold"})
			}},
		},
	}
	p.ModifyAttributes.Add(sanitize.Modifier{
		"b": {func(_ string, attrs *[]html.Attribute) {
			*attrs = append(*attrs, html.Attribute{Key: "id", Val: "b1"})
		}},
	})
	got := p.SanitizeString("<b>text</b>")
	tst.Is(`<b class="bold" id="b1">text</b>`, got, t)
}

func TestPolicy_FilterPrecedence(t *testing.T) {
	tst.Go(t)

	t.Run("Allow filter not bypassed by nil Must filter", func(t *testing.T) {
		p := &sanitize.Policy{
			Allow: sanitize.Filter{
				"a": {"href": func(v string) bool { return strings.HasPrefix(v, "https://allowed.example/") }},
			},
			Must: sanitize.Filter{
				"a": {"href": nil},
			},
			URIs: policies.NewURIs(),
		}
		tst.Is(`<a href="https://allowed.example/ok">ok</a>`, p.SanitizeString(`<a href="https://allowed.example/ok">ok</a>`), t)
		tst.Is(`no`, p.SanitizeString(`<a href="https://other.example/no">no</a>`), t)
	})

	t.Run("tag-specific Allow filter not bypassed by AllTags", func(t *testing.T) {
		p := &sanitize.Policy{
			Allow: sanitize.Filter{
				"a":              {"title": func(v string) bool { return v == "safe" }},
				sanitize.AllTags: {"title": nil},
			},
		}
		tst.Is(`<a title="safe">ok</a>`, p.SanitizeString(`<a title="safe">ok</a>`), t)
		tst.Is(`<a>no</a>`, p.SanitizeString(`<a title="other">no</a>`), t)
	})

	t.Run("tag-specific rule can loosen AllTags filter", func(t *testing.T) {
		p := &sanitize.Policy{
			Allow: sanitize.Filter{
				"a":              {"title": nil},
				"b":              nil,
				sanitize.AllTags: {"title": func(v string) bool { return v == "safe" }},
			},
		}
		tst.Is(`<a title="other">ok</a>`, p.SanitizeString(`<a title="other">ok</a>`), t)
		tst.Is(`<b>no</b>`, p.SanitizeString(`<b title="other">no</b>`), t)
		tst.Is(`<b title="safe">ok</b>`, p.SanitizeString(`<b title="safe">ok</b>`), t)
	})
}

type failingReader struct{ err error }

func (f failingReader) Read([]byte) (int, error) { return 0, f.err }

func TestPolicy_ErrorAndPanicHandling(t *testing.T) {
	tst.Go(t)

	t.Run("recovers panic from custom modifier", func(t *testing.T) {
		p := &sanitize.Policy{
			Allow: sanitize.Filter{"b": nil},
			ModifyAttributes: sanitize.Modifier{
				"b": {func(string, *[]html.Attribute) { panic("boom") }},
			},
		}
		var gotMsg string
		var gotErr error
		var out bytes.Buffer
		err := p.SanitizeInspect(&out, strings.NewReader(`<b>hi</b>`), func(msg string, e error) {
			gotMsg = msg
			gotErr = e
		})
		tst.No(err, t)
		tst.Is("", out.String(), t)
		tst.Is("panic in sanitize", gotMsg, t)
		tst.Be(gotErr != nil, t)
	})

	t.Run("nil policy, nil errSink, nil src, nil modifier do not panic", func(t *testing.T) {
		var nilP *sanitize.Policy
		tst.Is("", nilP.SanitizeString("<b>hi</b>"), t)

		p := &sanitize.Policy{
			Allow: sanitize.Filter{"b": nil},
			ModifyAttributes: sanitize.Modifier{
				"b": {nil},
			},
		}
		var out bytes.Buffer
		tst.No(p.SanitizeInspect(&out, nil, nil), t)
		tst.Is("", out.String(), t)
		tst.No(p.SanitizeInspect(&out, strings.NewReader("<b>hi</b>"), nil), t)
		tst.Is("<b>hi</b>", out.String(), t)
	})

	t.Run("propagates src I/O errors", func(t *testing.T) {
		p := &sanitize.Policy{}
		ioErr := errors.New("read failed")
		var out bytes.Buffer
		err := p.Sanitize(&out, failingReader{err: ioErr})
		tst.Be(errors.Is(err, ioErr), t)
		tst.Is("", out.String(), t)
	})

	t.Run("nil dst returns error and default URIs blocks extended URI attrs", func(t *testing.T) {
		p := &sanitize.Policy{
			Allow: sanitize.Filter{
				"iframe": {"src": nil, "srcdoc": nil},
				"meta":   {"content": nil},
				"portal": {"src": nil},
				"img":    {"dynsrc": nil, "lowsrc": nil},
				"embed":  {"code": nil, "pluginspage": nil},
				"param":  {"value": nil},
				"div":    {"xml:base": nil},
			},
		}
		err := p.Sanitize(nil, strings.NewReader(`<div>hi</div>`))
		tst.Be(err != nil, t)

		got := p.SanitizeString(`<iframe src="https://example.com" srcdoc="<b>x</b>"></iframe><meta content="0;url=javascript:alert(1)"><portal src="https://example.com"></portal><img dynsrc="javascript:alert(1)" lowsrc="https://example.com/a.png"><embed code="x" pluginspage="https://example.com"><param value="https://example.com"><div xml:base="https://evil.com">ok</div>`)
		tst.Is(`<iframe></iframe><meta/><portal></portal><img/><embed/><param/><div>ok</div>`, got, t)
	})

	t.Run("custom URIs returning nil validator fails closed on attribute without panic", func(t *testing.T) {
		p := &sanitize.Policy{
			Allow: sanitize.Filter{
				"a": {"href": nil, "title": nil},
			},
			URIs: nilValidatorURIs{},
		}
		got := p.SanitizeString(`<a href="https://example.com" title="ok">link</a>`)
		tst.Is(`<a title="ok">link</a>`, got, t)
	})
}

type nilValidatorURIs struct{}

func (nilValidatorURIs) Validator(tag sanitize.TagName, attr sanitize.AttributeName) (sanitize.AttributeFilter, bool) {
	if tag == "a" && attr == "href" {
		return nil, true
	}
	return nil, false
}
