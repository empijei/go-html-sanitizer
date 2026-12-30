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
	t.Parallel()

	t.Run("null byte", func(t *testing.T) {
		a := tst.Go(t)
		p := &sanitize.Policy{}
		got := p.SanitizeString("\x00 ")
		a.Is(` `, got)
	})
	t.Run("empty allow", func(t *testing.T) {
		a := tst.Go(t)
		p := &sanitize.Policy{}
		got := p.SanitizeString(`prefix <a href="javascript:void(0)">link text</a> suffix<!--comment-->`)
		a.Is(`prefix link text suffix`, got)
	})

	t.Run("all are allowed", func(t *testing.T) {
		a := tst.Go(t)
		p := a.Do((&sanitize.PolicyBuilder{
			Allow: sanitize.Filter{
				"b": sanitize.NoAttributes,
				"u": sanitize.NoAttributes,
			},
		}).Build())
		got := p.SanitizeString(`normal text <b>bold text</b> <u>underlined</u>`)
		a.Is(`normal text <b>bold text</b> <u>underlined</u>`, got)
	})
	t.Run("allow harmless", func(t *testing.T) {
		a := tst.Go(t)
		p := a.Do((&sanitize.PolicyBuilder{
			Allow: sanitize.Filter{
				"b": sanitize.NoAttributes,
			},
		}).Build())
		got := p.SanitizeString(`normal text <b>bold text</b> <div>not allowed</div>`)
		a.Is(`normal text <b>bold text</b> not allowed`, got)
	})
	t.Run("allow global", func(t *testing.T) {
		a := tst.Go(t)
		p := a.Do((&sanitize.PolicyBuilder{
			Allow: sanitize.Filter{
				"span": sanitize.NoAttributes,
				sanitize.AllTags: {
					"lang": func(attrValue string) (keep bool) { return len(attrValue) >= 2 },
				},
			},
		}).Build())
		got := p.SanitizeString(`normal text <span lang="en">english text</span> <span lang="">bad lang</span>`)
		a.Is(`normal text <span lang="en">english text</span> <span>bad lang</span>`, got)
	})

	t.Run("remove", func(t *testing.T) {
		a := tst.Go(t)
		p := a.Do((&sanitize.PolicyBuilder{
			Allow: sanitize.Filter{
				"b": sanitize.NoAttributes,
			},
			Remove: map[sanitize.TagName]string{
				"b": "REMOVED",
			},
		}).Build())
		got := p.SanitizeString(`normal text <b>bold text</b> <div>not allowed</div>`)
		a.Is(`normal text REMOVED not allowed`, got)
	})

	t.Run("add attribute", func(t *testing.T) {
		a := tst.Go(t)
		p := a.Do((&sanitize.PolicyBuilder{
			Allow: sanitize.Filter{
				"a": {"href": sanitize.AnyValue, "rel": sanitize.AnyValue},
			},
			URIs: policies.NewURIs(),
			ModifyAttributes: sanitize.Modifier{
				"a": {func(_ string, attrs *[]html.Attribute) {
					sanitize.SetAttribute(attrs, "rel", "nofollow")
				}},
			},
		}).Build())
		got := p.SanitizeString(`prefix <a href="/foo">link text</a> suffix`)
		a.Is(`prefix <a href="/foo" rel="nofollow">link text</a> suffix`, got)

		// Existing user-supplied attribute must not shadow SetAttribute.
		got = p.SanitizeString(`prefix <a href="/foo" rel="opener">link text</a> suffix`)
		a.Is(`prefix <a href="/foo" rel="nofollow">link text</a> suffix`, got)
	})

	t.Run("must after filter", func(t *testing.T) {
		a := tst.Go(t)
		p := a.Do((&sanitize.PolicyBuilder{
			Allow: sanitize.Filter{
				"a": sanitize.NoAttributes,
			},
			Must: sanitize.Filter{
				"a": {"href": sanitize.AnyValue},
			},
			URIs: policies.NewURIs(),
		}).Build())
		got := p.SanitizeString(`prefix <a href="javascript:foo()">link text</a> suffix`)
		a.Is(`prefix link text suffix`, got)
	})

	t.Run("must before filter", func(t *testing.T) {
		a := tst.Go(t)
		p := a.Do((&sanitize.PolicyBuilder{
			Allow: sanitize.Filter{
				"a": sanitize.NoAttributes,
			},
			Must: sanitize.Filter{
				"a": {"href": sanitize.AnyValue},
			},
			URIs: policies.NewURIs(),
		}).Build())
		got := p.SanitizeString(`prefix <a>link text</a> suffix`)
		a.Is(`prefix link text suffix`, got)
	})

	t.Run("must yes", func(t *testing.T) {
		a := tst.Go(t)
		p := a.Do((&sanitize.PolicyBuilder{
			Allow: sanitize.Filter{
				"a": sanitize.NoAttributes,
			},
			Must: sanitize.Filter{
				"a": {"href": sanitize.AnyValue},
			},
			URIs: policies.NewURIs(),
		}).Build())
		got := p.SanitizeString(`prefix <a href="https://foo.bar">link text</a> suffix`)
		a.Is(`prefix <a href="https://foo.bar">link text</a> suffix`, got)
	})

	t.Run("must does not implicitly allow tag", func(t *testing.T) {
		a := tst.Go(t)
		p := a.Do((&sanitize.PolicyBuilder{
			Must: sanitize.Filter{
				"a": {"href": sanitize.AnyValue},
			},
			URIs: policies.NewURIs(),
		}).Build())
		got := p.SanitizeString(`prefix <a href="https://foo.bar">link text</a> suffix`)
		a.Is(`prefix link text suffix`, got)
	})

	t.Run("styles", func(t *testing.T) {
		a := tst.Go(t)
		p := a.Do((&sanitize.PolicyBuilder{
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
		}).Build())
		got := p.SanitizeString(`<b style="color:red">text</b><u style="color:blue">text</u>`)
		a.Is(`<b>text</b><u style="color: blue">text</u>`, got)
	})

	t.Run("duplicate style attributes cannot bypass Style", func(t *testing.T) {
		a := tst.Go(t)
		p := a.Do((&sanitize.PolicyBuilder{
			Allow: sanitize.Filter{
				"b": sanitize.NoAttributes,
				"u": sanitize.NoAttributes,
			},
			Style: func(_ sanitize.TagName, style sanitize.StyleToken) bool {
				return style.Property == "color"
			},
		}).Build())
		got := p.SanitizeString(`<b style="position: fixed" style="color: red">text</b>`)
		a.Is(`<b>text</b>`, got)

		got = p.SanitizeString(`<u style="color: blue; position: fixed" style="position: absolute">text</u>`)
		a.Is(`<u style="color: blue">text</u>`, got)
	})

	t.Run("foreign content namespace isolation", func(t *testing.T) {
		a := tst.Go(t)
		p := a.Do((&sanitize.PolicyBuilder{
			Allow: sanitize.Filter{
				"p":      sanitize.NoAttributes,
				"br":     sanitize.NoAttributes,
				"wbr":    sanitize.NoAttributes,
				"a":      {"href": sanitize.AnyValue},
				"iframe": {"src": sanitize.AnyValue},
			},
			URIs: policies.NewURIs(),
		}).Build())
		// Void element with children inside <svg> (non-breakout tag <wbr>) must not cause html.Render to fail and wipe output.
		got := p.SanitizeString(`<p>before</p><svg><wbr>inside</wbr></svg><p>after</p>`)
		a.Is(`<p>before</p><p>after</p>`, got)

		// HTML5 foreign-content breakout tag <br> exits <svg> into HTML safely.
		got = p.SanitizeString(`<p>before</p><svg><br>inside</br></svg><p>after</p>`)
		a.Is(`<p>before</p><br/>inside<br/><p>after</p>`, got)

		// Foreign elements sharing HTML tag names must not be promoted into HTML.
		got = p.SanitizeString(`<p>ok</p><svg><a href="https://example.com">link</a></svg><math><mtext><p>math</p></mtext></math>`)
		a.Is(`<p>ok</p>`, got)

		// Nested SVG iframe must not survive into HTML; <p> breaks out of <svg> into HTML.
		got = p.SanitizeString(`<svg><iframe src="https://example.com"><iframe src="https://example.com"></iframe><p>breakout</p></iframe></svg><p>safe</p>`)
		a.Is(`<p>breakout</p><p>safe</p>`, got)

		got = p.SanitizeString(`<svg><iframe src="https://example.com"><iframe src="https://example.com"></iframe></iframe></svg><p>safe</p>`)
		a.Is(`<p>safe</p>`, got)
	})

	t.Run("allowed literal-child rawtext elements strip children and never emit plaintext", func(t *testing.T) {
		a := tst.Go(t)
		p := a.Do((&sanitize.PolicyBuilder{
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
		}).Build())
		a.Is(`<iframe src="https://example.com"></iframe>`, p.SanitizeString(`<iframe src="https://example.com"><b>fallback</b></iframe>`))
		a.Is(`<noscript></noscript>`, p.SanitizeString(`<noscript><img src=x onerror=alert(1)></noscript>`))
		a.Is(`<noembed></noembed>`, p.SanitizeString(`<noembed><img src=x></noembed>`))
		a.Is(`<noframes></noframes>`, p.SanitizeString(`<noframes><img src=x></noframes>`))
		a.Is(`<script></script>`, p.SanitizeString(`<script>alert(1)</script>`))
		a.Is(`<style></style>`, p.SanitizeString(`<style>body{display:none}</style>`))
		a.Is(`<xmp></xmp>`, p.SanitizeString(`<xmp><img src=x></xmp>`))
		// <plaintext> is never emitted unclosed; its text is HTML-escaped.
		a.Is(`<p>before</p>&lt;b&gt;after&lt;/b&gt;`, p.SanitizeString(`<p>before</p><plaintext><b>after</b>`))
	})

	t.Run("PolicyBuilder.Style filters style without Allow style entry", func(t *testing.T) {
		a := tst.Go(t)
		p := a.Do((&sanitize.PolicyBuilder{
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
		}).Build())
		a.Is(`<span style="color: red">ok</span>`, p.SanitizeString(`<span style="color: red; position: fixed">ok</span>`))
		a.Is(`<b>drop</b>`, p.SanitizeString(`<b style="color: green">drop</b>`))
		a.Is(`<span>drop</span>`, p.SanitizeString(`<span style="color: red !important">drop</span>`))
	})

	t.Run("MaxDepth fails closed on deeply nested DOM", func(t *testing.T) {
		a := tst.Go(t)
		p := a.Do((&sanitize.PolicyBuilder{
			Allow:    sanitize.Filter{"div": sanitize.NoAttributes},
			MaxDepth: 5,
		}).Build())
		okHTML := strings.Repeat("<div>", 5) + "ok" + strings.Repeat("</div>", 5)
		a.Is(okHTML, p.SanitizeString(okHTML))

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
		a.No(err)
		a.Is("", out.String())
		a.Is("sanitize", gotMsg)
		a.Be(gotErr != nil)
	})

	t.Run("Build rejects nil builder and nil AttributeFilter", func(t *testing.T) {
		a := tst.Go(t)
		var nilB *sanitize.PolicyBuilder
		_, err := nilB.Build()
		a.Be(err != nil)

		_, err = (&sanitize.PolicyBuilder{
			Allow: sanitize.Filter{"a": {"href": nil}},
		}).Build()
		a.Be(err != nil)

		_, err = (&sanitize.PolicyBuilder{
			Allow: sanitize.Filter{sanitize.AllTags: {"id": nil}},
		}).Build()
		a.Be(err != nil)

		_, err = (&sanitize.PolicyBuilder{
			Allow: sanitize.Filter{"a": sanitize.NoAttributes},
			Must:  sanitize.Filter{"a": {"href": nil}},
		}).Build()
		a.Be(err != nil)
	})

	t.Run("Build rejects non-lowercase keys, unsupported AllTags, and invalid URI schemes", func(t *testing.T) {
		a := tst.Go(t)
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
			a.Be(err != nil)
		}

		uUpper := policies.NewURIs()
		uUpper.AllowSchemes["HTTPS"] = nil
		_, err := (&sanitize.PolicyBuilder{URIs: uUpper}).Build()
		a.Be(err != nil)

		uEmpty := policies.NewURIs()
		uEmpty.AllowSchemes[""] = nil
		_, err = (&sanitize.PolicyBuilder{URIs: uEmpty}).Build()
		a.Be(err != nil)
	})

	t.Run("PolicyBuilder.Clone and Build isolate mutable maps, slices, and URIs", func(t *testing.T) {
		a := tst.Go(t)
		var nilB *sanitize.PolicyBuilder
		a.Be(nilB.Clone() == nil)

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
		built := a.Do(orig.Build())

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
		a.Is(`<a href="/local">ok</a>`, built.SanitizeString(`<a href="/local">ok</a>`))
		a.Is(`no`, built.SanitizeString(`<a href="http://example.com">no</a>`))
		a.Is(`text`, built.SanitizeString(`<div>text</div>`))

		// Cloned builder must remain unaffected by orig's mutations and vice versa.
		a.Is(true, cp.URIs.(*policies.URIs).BlockRelative)
		_, cpHasHTTP := cp.URIs.(*policies.URIs).AllowSchemes["http"]
		a.Is(false, cpHasHTTP)
		_, origHasRel := orig.Allow["a"]["rel"]
		a.Is(false, origHasRel)
		_, origHasMustA := orig.Must["a"]
		a.Is(true, origHasMustA)
		a.Is(1, len(orig.ModifyAttributes["a"]))
		a.Is(64, cp.MaxDepth)
	})

	t.Run("SetAttribute handles namespaces and duplicates", func(t *testing.T) {
		a := tst.Go(t)
		sanitize.SetAttribute(nil, "a", "b") // must not panic
		attrs := []html.Attribute{
			{Key: "rel", Val: "opener"},
			{Key: "href", Val: "/x"},
			{Key: "rel", Val: "dup"},
		}
		sanitize.SetAttribute(&attrs, "rel", "nofollow")
		a.Is([]html.Attribute{
			{Key: "rel", Val: "nofollow"},
			{Key: "href", Val: "/x"},
		}, attrs)

		sanitize.SetAttribute(&attrs, "xlink:href", "https://example.com")
		a.Is(html.Attribute{Namespace: "xlink", Key: "href", Val: "https://example.com"}, attrs[len(attrs)-1])

		// Must also replace HTML-namespace attributes whose Key contains ":" (as parsed by x/net/html).
		htmlAttrs := []html.Attribute{
			{Namespace: "", Key: "xlink:href", Val: "evil"},
		}
		sanitize.SetAttribute(&htmlAttrs, "xlink:href", "https://safe.example")
		a.Is([]html.Attribute{{Namespace: "", Key: "xlink:href", Val: "https://safe.example"}}, htmlAttrs)
	})

	t.Run("explicit Remove replacement works for foreign root tags", func(t *testing.T) {
		a := tst.Go(t)
		p := a.Do((&sanitize.PolicyBuilder{
			Allow:  sanitize.Filter{"p": sanitize.NoAttributes},
			Remove: map[sanitize.TagName]string{"svg": "[svg]"},
		}).Build())
		got := p.SanitizeString(`<p>a</p><svg><wbr>x</wbr></svg><p>b</p>`)
		a.Is(`<p>a</p>[svg]<p>b</p>`, got)
	})
}

func TestPolicy_ModifierAdd(t *testing.T) {
	a := tst.Go(t)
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
	p := a.Do(b.Build())
	got := p.SanitizeString("<b>text</b>")
	a.Is(`<b class="bold" id="b1">text</b>`, got)
}

func TestPolicy_FilterPrecedence(t *testing.T) {
	t.Parallel()

	t.Run("Allow filter not bypassed by AnyValue Must filter", func(t *testing.T) {
		a := tst.Go(t)
		p := a.Do((&sanitize.PolicyBuilder{
			Allow: sanitize.Filter{
				"a": {"href": func(v string) bool { return strings.HasPrefix(v, "https://allowed.example/") }},
			},
			Must: sanitize.Filter{
				"a": {"href": sanitize.AnyValue},
			},
			URIs: policies.NewURIs(),
		}).Build())
		a.Is(`<a href="https://allowed.example/ok">ok</a>`, p.SanitizeString(`<a href="https://allowed.example/ok">ok</a>`))
		a.Is(`no`, p.SanitizeString(`<a href="https://other.example/no">no</a>`))
	})

	t.Run("tag-specific Allow filter not bypassed by AllTags", func(t *testing.T) {
		a := tst.Go(t)
		p := a.Do((&sanitize.PolicyBuilder{
			Allow: sanitize.Filter{
				"a":              {"title": func(v string) bool { return v == "safe" }},
				sanitize.AllTags: {"title": sanitize.AnyValue},
			},
		}).Build())
		a.Is(`<a title="safe">ok</a>`, p.SanitizeString(`<a title="safe">ok</a>`))
		a.Is(`<a>no</a>`, p.SanitizeString(`<a title="other">no</a>`))
	})

	t.Run("tag-specific rule can loosen AllTags filter", func(t *testing.T) {
		a := tst.Go(t)
		p := a.Do((&sanitize.PolicyBuilder{
			Allow: sanitize.Filter{
				"a":              {"title": sanitize.AnyValue},
				"b":              sanitize.NoAttributes,
				sanitize.AllTags: {"title": func(v string) bool { return v == "safe" }},
			},
		}).Build())
		a.Is(`<a title="other">ok</a>`, p.SanitizeString(`<a title="other">ok</a>`))
		a.Is(`<b>no</b>`, p.SanitizeString(`<b title="other">no</b>`))
		a.Is(`<b title="safe">ok</b>`, p.SanitizeString(`<b title="safe">ok</b>`))
	})
}

type failingReader struct{ err error }

func (f failingReader) Read([]byte) (int, error) { return 0, f.err }

func TestPolicy_ErrorAndPanicHandling(t *testing.T) {
	t.Parallel()

	t.Run("recovers panic from custom modifier", func(t *testing.T) {
		a := tst.Go(t)
		p := a.Do((&sanitize.PolicyBuilder{
			Allow: sanitize.Filter{"b": sanitize.NoAttributes},
			ModifyAttributes: sanitize.Modifier{
				"b": {func(string, *[]html.Attribute) { panic("boom") }},
			},
		}).Build())
		var gotMsg string
		var gotErr error
		var out bytes.Buffer
		err := p.SanitizeInspect(&out, strings.NewReader(`<b>hi</b>`), &sanitize.Inspector{
			OnError: func(msg string, e error) {
				gotMsg = msg
				gotErr = e
			},
		})
		a.No(err)
		a.Is("", out.String())
		a.Is("panic in sanitize", gotMsg)
		a.Be(gotErr != nil)
	})

	t.Run("nil policy, nil errSink, nil src, nil modifier do not panic", func(t *testing.T) {
		a := tst.Go(t)
		var nilP *sanitize.Policy
		a.Is("", nilP.SanitizeString("<b>hi</b>"))

		p := a.Do((&sanitize.PolicyBuilder{
			Allow: sanitize.Filter{"b": sanitize.NoAttributes},
			ModifyAttributes: sanitize.Modifier{
				"b": {nil},
			},
		}).Build())
		var out bytes.Buffer
		a.No(p.SanitizeInspect(&out, nil, nil))
		a.Is("", out.String())
		a.No(p.SanitizeInspect(&out, strings.NewReader("<b>hi</b>"), nil))
		a.Is("<b>hi</b>", out.String())
	})

	t.Run("propagates src I/O errors", func(t *testing.T) {
		a := tst.Go(t)
		p := &sanitize.Policy{}
		ioErr := errors.New("read failed")
		var out bytes.Buffer
		err := p.Sanitize(&out, failingReader{err: ioErr})
		a.Be(errors.Is(err, ioErr))
		a.Is("", out.String())
	})

	t.Run("nil dst returns error and default URIs blocks extended URI attrs", func(t *testing.T) {
		a := tst.Go(t)
		p := a.Do((&sanitize.PolicyBuilder{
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
		}).Build())
		err := p.Sanitize(nil, strings.NewReader(`<div>hi</div>`))
		a.Be(err != nil)

		got := p.SanitizeString(`<iframe src="https://example.com" srcdoc="<b>x</b>"></iframe><meta content="0;url=javascript:alert(1)"><portal src="https://example.com"></portal><img dynsrc="javascript:alert(1)" lowsrc="https://example.com/a.png"><embed code="x" pluginspage="https://example.com"><param value="https://example.com"><div xml:base="https://evil.com">ok</div><a attributionsrc="https://tracker.example">a</a><fencedframe src="https://example.com"></fencedframe><model src="https://example.com/m.usdz"></model>`)
		a.Is(`<iframe></iframe><meta/><portal></portal><img/><embed/><param/><div>ok</div><a>a</a><fencedframe></fencedframe><model></model>`, got)
	})

	t.Run("custom URIs returning nil validator fails closed on attribute without panic", func(t *testing.T) {
		a := tst.Go(t)
		p := a.Do((&sanitize.PolicyBuilder{
			Allow: sanitize.Filter{
				"a": {"href": sanitize.AnyValue, "title": sanitize.AnyValue},
			},
			URIs: nilValidatorURIs{},
		}).Build())
		got := p.SanitizeString(`<a href="https://example.com" title="ok">link</a>`)
		a.Is(`<a title="ok">link</a>`, got)
	})
}

type nilValidatorURIs struct{}

func (nilValidatorURIs) Validator(tag sanitize.TagName, attr sanitize.AttributeName) (sanitize.AttributeFilter, bool) {
	if tag == "a" && attr == "href" {
		return nil, true
	}
	return nil, false
}
