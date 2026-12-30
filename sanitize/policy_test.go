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

func mustBuild(t *testing.T, b *sanitize.PolicyBuilder) *sanitize.Policy {
	t.Helper()
	return tst.Do(b.Build())(t)
}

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
		p := mustBuild(t, &sanitize.PolicyBuilder{
			Allow: sanitize.Filter{
				"b": sanitize.NoAttributes,
				"u": sanitize.NoAttributes,
			},
		})
		got := p.SanitizeString(`normal text <b>bold text</b> <u>underlined</u>`)
		tst.Is(`normal text <b>bold text</b> <u>underlined</u>`, got, t)
	})
	t.Run("allow harmless", func(t *testing.T) {
		p := mustBuild(t, &sanitize.PolicyBuilder{
			Allow: sanitize.Filter{
				"b": sanitize.NoAttributes,
			},
		})
		got := p.SanitizeString(`normal text <b>bold text</b> <div>not allowed</div>`)
		tst.Is(`normal text <b>bold text</b> not allowed`, got, t)
	})
	t.Run("allow global", func(t *testing.T) {
		p := mustBuild(t, &sanitize.PolicyBuilder{
			Allow: sanitize.Filter{
				"span": sanitize.NoAttributes,
				sanitize.AllTags: {
					"lang": func(attrValue string) (keep bool) { return len(attrValue) >= 2 },
				},
			},
		})
		got := p.SanitizeString(`normal text <span lang="en">english text</span> <span lang="">bad lang</span>`)
		tst.Is(`normal text <span lang="en">english text</span> <span>bad lang</span>`, got, t)
	})

	t.Run("remove", func(t *testing.T) {
		p := mustBuild(t, &sanitize.PolicyBuilder{
			Allow: sanitize.Filter{
				"b": sanitize.NoAttributes,
			},
			Remove: map[sanitize.TagName]string{
				"b": "REMOVED",
			},
		})
		got := p.SanitizeString(`normal text <b>bold text</b> <div>not allowed</div>`)
		tst.Is(`normal text REMOVED not allowed`, got, t)
	})

	t.Run("add attribute", func(t *testing.T) {
		p := mustBuild(t, &sanitize.PolicyBuilder{
			Allow: sanitize.Filter{
				"a": {"href": sanitize.AnyValue, "rel": sanitize.AnyValue},
			},
			URIs: policies.NewURIs(),
			ModifyAttributes: sanitize.Modifier{
				"a": {func(_ string, attrs *[]html.Attribute) {
					sanitize.SetAttribute(attrs, "rel", "nofollow")
				}},
			},
		})
		got := p.SanitizeString(`prefix <a href="/foo">link text</a> suffix`)
		tst.Is(`prefix <a href="/foo" rel="nofollow">link text</a> suffix`, got, t)

		// Existing user-supplied attribute must not shadow SetAttribute.
		got = p.SanitizeString(`prefix <a href="/foo" rel="opener">link text</a> suffix`)
		tst.Is(`prefix <a href="/foo" rel="nofollow">link text</a> suffix`, got, t)
	})

	t.Run("must after filter", func(t *testing.T) {
		p := mustBuild(t, &sanitize.PolicyBuilder{
			Allow: sanitize.Filter{
				"a": sanitize.NoAttributes,
			},
			Must: sanitize.Filter{
				"a": {"href": sanitize.AnyValue},
			},
			URIs: policies.NewURIs(),
		})
		got := p.SanitizeString(`prefix <a href="javascript:foo()">link text</a> suffix`)
		tst.Is(`prefix link text suffix`, got, t)
	})

	t.Run("must before filter", func(t *testing.T) {
		p := mustBuild(t, &sanitize.PolicyBuilder{
			Allow: sanitize.Filter{
				"a": sanitize.NoAttributes,
			},
			Must: sanitize.Filter{
				"a": {"href": sanitize.AnyValue},
			},
			URIs: policies.NewURIs(),
		})
		got := p.SanitizeString(`prefix <a>link text</a> suffix`)
		tst.Is(`prefix link text suffix`, got, t)
	})

	t.Run("must yes", func(t *testing.T) {
		p := mustBuild(t, &sanitize.PolicyBuilder{
			Allow: sanitize.Filter{
				"a": sanitize.NoAttributes,
			},
			Must: sanitize.Filter{
				"a": {"href": sanitize.AnyValue},
			},
			URIs: policies.NewURIs(),
		})
		got := p.SanitizeString(`prefix <a href="https://foo.bar">link text</a> suffix`)
		tst.Is(`prefix <a href="https://foo.bar">link text</a> suffix`, got, t)
	})

	t.Run("must does not implicitly allow tag", func(t *testing.T) {
		p := mustBuild(t, &sanitize.PolicyBuilder{
			Must: sanitize.Filter{
				"a": {"href": sanitize.AnyValue},
			},
			URIs: policies.NewURIs(),
		})
		got := p.SanitizeString(`prefix <a href="https://foo.bar">link text</a> suffix`)
		tst.Is(`prefix link text suffix`, got, t)
	})

	t.Run("styles", func(t *testing.T) {
		p := mustBuild(t, &sanitize.PolicyBuilder{
			Allow: sanitize.Filter{
				"b": sanitize.NoAttributes,
				"u": sanitize.NoAttributes,
			},
			Style: func(tag sanitize.TagName, style sanitize.StyleToken) (keep bool) {
				switch tag {
				case "u", "i":
					return style.Property == "color"
				}
				return false
			},
		})
		got := p.SanitizeString(`<b style="color:red">text</b><u style="color:blue">text</u>`)
		tst.Is(`<b>text</b><u style="color: blue">text</u>`, got, t)
	})

	t.Run("duplicate style attributes cannot bypass Style", func(t *testing.T) {
		p := mustBuild(t, &sanitize.PolicyBuilder{
			Allow: sanitize.Filter{
				"b": sanitize.NoAttributes,
				"u": sanitize.NoAttributes,
			},
			Style: func(_ sanitize.TagName, style sanitize.StyleToken) bool {
				return style.Property == "color"
			},
		})
		got := p.SanitizeString(`<b style="position: fixed" style="color: red">text</b>`)
		tst.Is(`<b>text</b>`, got, t)

		got = p.SanitizeString(`<u style="color: blue; position: fixed" style="position: absolute">text</u>`)
		tst.Is(`<u style="color: blue">text</u>`, got, t)
	})

	t.Run("foreign content namespace isolation", func(t *testing.T) {
		p := mustBuild(t, &sanitize.PolicyBuilder{
			Allow: sanitize.Filter{
				"p":      sanitize.NoAttributes,
				"br":     sanitize.NoAttributes,
				"a":      {"href": sanitize.AnyValue},
				"iframe": {"src": sanitize.AnyValue},
			},
			URIs: policies.NewURIs(),
		})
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
		p := mustBuild(t, &sanitize.PolicyBuilder{
			Allow: sanitize.Filter{
				"iframe":    {"src": sanitize.AnyValue},
				"noscript":  sanitize.NoAttributes,
				"noembed":   sanitize.NoAttributes,
				"noframes":  sanitize.NoAttributes,
				"script":    sanitize.NoAttributes,
				"style":     sanitize.NoAttributes,
				"xmp":       sanitize.NoAttributes,
				"plaintext": sanitize.NoAttributes,
				"p":         sanitize.NoAttributes,
			},
			URIs: policies.NewURIs(),
		})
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

	t.Run("PolicyBuilder.Style filters style without Allow style entry", func(t *testing.T) {
		p := mustBuild(t, &sanitize.PolicyBuilder{
			Allow: sanitize.Filter{
				"span": sanitize.NoAttributes,
				"b":    sanitize.NoAttributes,
			},
			Style: func(_ sanitize.TagName, tok sanitize.StyleToken) bool {
				if tok.Important {
					return false
				}
				return tok.Property == "color" && (tok.Expression == "red" || tok.Expression == "blue")
			},
		})
		tst.Is(`<span style="color: red">ok</span>`, p.SanitizeString(`<span style="color: red; position: fixed">ok</span>`), t)
		tst.Is(`<b>drop</b>`, p.SanitizeString(`<b style="color: green">drop</b>`), t)
		tst.Is(`<span>drop</span>`, p.SanitizeString(`<span style="color: red !important">drop</span>`), t)
	})

	t.Run("MaxDepth fails closed on deeply nested DOM", func(t *testing.T) {
		p := mustBuild(t, &sanitize.PolicyBuilder{
			Allow:    sanitize.Filter{"div": sanitize.NoAttributes},
			MaxDepth: 5,
		})
		okHTML := strings.Repeat("<div>", 5) + "ok" + strings.Repeat("</div>", 5)
		tst.Is(okHTML, p.SanitizeString(okHTML), t)

		tooDeep := strings.Repeat("<div>", 6) + "boom" + strings.Repeat("</div>", 6)
		var gotMsg string
		var gotErr error
		var out bytes.Buffer
		err := p.SanitizeInspect(&out, strings.NewReader(tooDeep), &sanitize.Inspector{
			OnError: func(msg string, e error) {
				gotMsg = msg
				gotErr = e
			},
		})
		tst.No(err, t)
		tst.Is("", out.String(), t)
		tst.Is("sanitize", gotMsg, t)
		tst.Be(gotErr != nil, t)
	})

	t.Run("Build rejects nil builder and nil AttributeFilter", func(t *testing.T) {
		var nilB *sanitize.PolicyBuilder
		_, err := nilB.Build()
		tst.Be(err != nil, t)

		_, err = (&sanitize.PolicyBuilder{
			Allow: sanitize.Filter{"a": {"href": nil}},
		}).Build()
		tst.Be(err != nil, t)

		_, err = (&sanitize.PolicyBuilder{
			Allow: sanitize.Filter{sanitize.AllTags: {"id": nil}},
		}).Build()
		tst.Be(err != nil, t)

		_, err = (&sanitize.PolicyBuilder{
			Allow: sanitize.Filter{"a": sanitize.NoAttributes},
			Must:  sanitize.Filter{"a": {"href": nil}},
		}).Build()
		tst.Be(err != nil, t)
	})

	t.Run("Build rejects non-lowercase keys, unsupported AllTags, and invalid URI schemes", func(t *testing.T) {
		badBuilders := []*sanitize.PolicyBuilder{
			{Allow: sanitize.Filter{"A": sanitize.NoAttributes}},
			{Allow: sanitize.Filter{"a": {"HREF": sanitize.AnyValue}}},
			{Allow: sanitize.Filter{"a": sanitize.NoAttributes}, Must: sanitize.Filter{"A": {"href": sanitize.AnyValue}}},
			{Allow: sanitize.Filter{"a": sanitize.NoAttributes}, Must: sanitize.Filter{"a": {"HREF": sanitize.AnyValue}}},
			{Allow: sanitize.Filter{"a": sanitize.NoAttributes}, Must: sanitize.Filter{sanitize.AllTags: {"id": sanitize.AnyValue}}},
			{Remove: map[sanitize.TagName]string{"SCRIPT": ""}},
			{Remove: map[sanitize.TagName]string{sanitize.AllTags: ""}},
			{ModifyAttributes: sanitize.Modifier{"IFRAME": {func(string, *[]html.Attribute) {}}}},
		}
		for _, b := range badBuilders {
			_, err := b.Build()
			tst.Be(err != nil, t)
		}

		uUpper := policies.NewURIs()
		uUpper.AllowSchemes["HTTPS"] = nil
		_, err := (&sanitize.PolicyBuilder{URIs: uUpper}).Build()
		tst.Be(err != nil, t)

		uEmpty := policies.NewURIs()
		uEmpty.AllowSchemes[""] = nil
		_, err = (&sanitize.PolicyBuilder{URIs: uEmpty}).Build()
		tst.Be(err != nil, t)
	})

	t.Run("PolicyBuilder.Clone and Build isolate mutable maps, slices, and URIs", func(t *testing.T) {
		var nilB *sanitize.PolicyBuilder
		tst.Be(nilB.Clone() == nil, t)

		u := policies.NewURIs()
		orig := &sanitize.PolicyBuilder{
			Allow: sanitize.Filter{
				"a": {"href": sanitize.AnyValue},
			},
			Must: sanitize.Filter{
				"a": {"href": sanitize.AnyValue},
			},
			ModifyAttributes: sanitize.Modifier{
				"a": {func(_ string, attrs *[]html.Attribute) {
					sanitize.SetAttribute(attrs, "rel", "nofollow")
				}},
			},
			Remove:   map[sanitize.TagName]string{"script": ""},
			URIs:     u,
			MaxDepth: 64,
		}
		built := mustBuild(t, orig)

		cp := orig.Clone()
		cp.Allow["a"]["rel"] = sanitize.AnyValue
		cp.Allow["b"] = sanitize.NoAttributes
		delete(cp.Must, "a")
		cp.Remove["div"] = ""
		cp.URIs.(*policies.URIs).BlockRelative = true
		cp.ModifyAttributes["a"] = append(cp.ModifyAttributes["a"], func(_ string, attrs *[]html.Attribute) {
			sanitize.SetAttribute(attrs, "target", "_blank")
		})

		// Mutate orig aggressively AFTER Build() as well.
		orig.Allow["div"] = sanitize.NoAttributes
		u.BlockRelative = true
		u.AllowSchemes["http"] = nil

		// Built policy must remain completely immutable.
		tst.Is(`<a href="/local">ok</a>`, built.SanitizeString(`<a href="/local">ok</a>`), t)
		tst.Is(`no`, built.SanitizeString(`<a href="http://example.com">no</a>`), t)
		tst.Is(`text`, built.SanitizeString(`<div>text</div>`), t)

		// Cloned builder must remain unaffected by orig's mutations and vice versa.
		tst.Is(true, cp.URIs.(*policies.URIs).BlockRelative, t)
		_, cpHasHTTP := cp.URIs.(*policies.URIs).AllowSchemes["http"]
		tst.Is(false, cpHasHTTP, t)
		_, origHasRel := orig.Allow["a"]["rel"]
		tst.Is(false, origHasRel, t)
		_, origHasMustA := orig.Must["a"]
		tst.Is(true, origHasMustA, t)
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
		p := mustBuild(t, &sanitize.PolicyBuilder{
			Allow:  sanitize.Filter{"p": sanitize.NoAttributes},
			Remove: map[sanitize.TagName]string{"svg": "[svg]"},
		})
		got := p.SanitizeString(`<p>a</p><svg><br>x</br></svg><p>b</p>`)
		tst.Is(`<p>a</p>[svg]<p>b</p>`, got, t)
	})
}

func TestPolicy_ModifierAdd(t *testing.T) {
	tst.Go(t)
	b := &sanitize.PolicyBuilder{
		Allow: sanitize.Filter{
			"b": {"class": sanitize.AnyValue, "id": sanitize.AnyValue},
		},
		ModifyAttributes: sanitize.Modifier{
			"b": {func(_ string, attrs *[]html.Attribute) {
				sanitize.SetAttribute(attrs, "class", "bold")
			}},
		},
	}
	b.ModifyAttributes.Add(sanitize.Modifier{
		"b": {func(_ string, attrs *[]html.Attribute) {
			sanitize.SetAttribute(attrs, "id", "b1")
		}},
	})
	p := mustBuild(t, b)
	got := p.SanitizeString("<b>text</b>")
	tst.Is(`<b class="bold" id="b1">text</b>`, got, t)
}

func TestPolicy_FilterPrecedence(t *testing.T) {
	tst.Go(t)

	t.Run("Allow filter not bypassed by AnyValue Must filter", func(t *testing.T) {
		p := mustBuild(t, &sanitize.PolicyBuilder{
			Allow: sanitize.Filter{
				"a": {"href": func(v string) bool { return strings.HasPrefix(v, "https://allowed.example/") }},
			},
			Must: sanitize.Filter{
				"a": {"href": sanitize.AnyValue},
			},
			URIs: policies.NewURIs(),
		})
		tst.Is(`<a href="https://allowed.example/ok">ok</a>`, p.SanitizeString(`<a href="https://allowed.example/ok">ok</a>`), t)
		tst.Is(`no`, p.SanitizeString(`<a href="https://other.example/no">no</a>`), t)
	})

	t.Run("tag-specific Allow filter not bypassed by AllTags", func(t *testing.T) {
		p := mustBuild(t, &sanitize.PolicyBuilder{
			Allow: sanitize.Filter{
				"a":              {"title": func(v string) bool { return v == "safe" }},
				sanitize.AllTags: {"title": sanitize.AnyValue},
			},
		})
		tst.Is(`<a title="safe">ok</a>`, p.SanitizeString(`<a title="safe">ok</a>`), t)
		tst.Is(`<a>no</a>`, p.SanitizeString(`<a title="other">no</a>`), t)
	})

	t.Run("tag-specific rule can loosen AllTags filter", func(t *testing.T) {
		p := mustBuild(t, &sanitize.PolicyBuilder{
			Allow: sanitize.Filter{
				"a":              {"title": sanitize.AnyValue},
				"b":              sanitize.NoAttributes,
				sanitize.AllTags: {"title": func(v string) bool { return v == "safe" }},
			},
		})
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
		p := mustBuild(t, &sanitize.PolicyBuilder{
			Allow: sanitize.Filter{"b": sanitize.NoAttributes},
			ModifyAttributes: sanitize.Modifier{
				"b": {func(string, *[]html.Attribute) { panic("boom") }},
			},
		})
		var gotMsg string
		var gotErr error
		var out bytes.Buffer
		err := p.SanitizeInspect(&out, strings.NewReader(`<b>hi</b>`), &sanitize.Inspector{
			OnError: func(msg string, e error) {
				gotMsg = msg
				gotErr = e
			},
		})
		tst.No(err, t)
		tst.Is("", out.String(), t)
		tst.Is("panic in sanitize", gotMsg, t)
		tst.Be(gotErr != nil, t)
	})

	t.Run("nil policy, nil errSink, nil src, nil modifier do not panic", func(t *testing.T) {
		var nilP *sanitize.Policy
		tst.Is("", nilP.SanitizeString("<b>hi</b>"), t)

		p := mustBuild(t, &sanitize.PolicyBuilder{
			Allow: sanitize.Filter{"b": sanitize.NoAttributes},
			ModifyAttributes: sanitize.Modifier{
				"b": {nil},
			},
		})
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
		p := mustBuild(t, &sanitize.PolicyBuilder{
			Allow: sanitize.Filter{
				"iframe": {"src": sanitize.AnyValue, "srcdoc": sanitize.AnyValue},
				"meta":   {"content": sanitize.AnyValue},
				"portal": {"src": sanitize.AnyValue},
				"img":    {"dynsrc": sanitize.AnyValue, "lowsrc": sanitize.AnyValue},
				"embed":       {"code": sanitize.AnyValue, "pluginspage": sanitize.AnyValue},
				"param":       {"value": sanitize.AnyValue},
				"div":         {"xml:base": sanitize.AnyValue},
				"a":           {"attributionsrc": sanitize.AnyValue},
				"fencedframe": {"src": sanitize.AnyValue},
				"model":       {"src": sanitize.AnyValue},
			},
		})
		err := p.Sanitize(nil, strings.NewReader(`<div>hi</div>`))
		tst.Be(err != nil, t)

		got := p.SanitizeString(`<iframe src="https://example.com" srcdoc="<b>x</b>"></iframe><meta content="0;url=javascript:alert(1)"><portal src="https://example.com"></portal><img dynsrc="javascript:alert(1)" lowsrc="https://example.com/a.png"><embed code="x" pluginspage="https://example.com"><param value="https://example.com"><div xml:base="https://evil.com">ok</div><a attributionsrc="https://tracker.example">a</a><fencedframe src="https://example.com"></fencedframe><model src="https://example.com/m.usdz"></model>`)
		tst.Is(`<iframe></iframe><meta/><portal></portal><img/><embed/><param/><div>ok</div><a>a</a><fencedframe></fencedframe><model></model>`, got, t)
	})

	t.Run("custom URIs returning nil validator fails closed on attribute without panic", func(t *testing.T) {
		p := mustBuild(t, &sanitize.PolicyBuilder{
			Allow: sanitize.Filter{
				"a": {"href": sanitize.AnyValue, "title": sanitize.AnyValue},
			},
			URIs: nilValidatorURIs{},
		})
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
