package sanitize_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/empijei/go-html-sanitizer/internal/testutil"
	"github.com/empijei/go-html-sanitizer/policies"
	"github.com/empijei/go-html-sanitizer/sanitize"
	"golang.org/x/net/html"
)

func TestPolicy_Sanitize(t *testing.T) {
	t.Parallel()

	t.Run("null byte", func(t *testing.T) {
		p := &sanitize.Policy{}
		testutil.Equal(t, ` `, p.SanitizeString("\x00 "))
	})
	t.Run("empty allow", func(t *testing.T) {
		p := &sanitize.Policy{}
		got := p.SanitizeString(`prefix <a href="javascript:void(0)">link text</a> suffix<!--comment-->`)
		testutil.Equal(t, `prefix link text suffix`, got)
	})

	t.Run("all are allowed", func(t *testing.T) {
		p := (&sanitize.PolicyBuilder{
			Allow: sanitize.Filter{
				"b": sanitize.NoAttributes,
				"u": sanitize.NoAttributes,
			},
		}).MustBuild()
		got := p.SanitizeString(`normal text <b>bold text</b> <u>underlined</u>`)
		testutil.Equal(t, `normal text <b>bold text</b> <u>underlined</u>`, got)
	})
	t.Run("allow harmless", func(t *testing.T) {
		p := (&sanitize.PolicyBuilder{
			Allow: sanitize.Filter{
				"b": sanitize.NoAttributes,
			},
		}).MustBuild()
		got := p.SanitizeString(`normal text <b>bold text</b> <div>not allowed</div>`)
		testutil.Equal(t, `normal text <b>bold text</b> not allowed`, got)
	})
	t.Run("allow global", func(t *testing.T) {
		p := (&sanitize.PolicyBuilder{
			Allow: sanitize.Filter{
				"span": sanitize.NoAttributes,
				sanitize.AllTags: {
					"lang": func(attrValue string) (keep bool) { return len(attrValue) >= 2 },
				},
			},
		}).MustBuild()
		got := p.SanitizeString(`normal text <span lang="en">english text</span> <span lang="">bad lang</span>`)
		testutil.Equal(t, `normal text <span lang="en">english text</span> <span>bad lang</span>`, got)
	})

	t.Run("remove", func(t *testing.T) {
		p := (&sanitize.PolicyBuilder{
			Allow: sanitize.Filter{
				"b": sanitize.NoAttributes,
			},
			Remove: map[sanitize.TagName]string{
				"b": "REMOVED",
			},
		}).MustBuild()
		got := p.SanitizeString(`normal text <b>bold text</b> <div>not allowed</div>`)
		testutil.Equal(t, `normal text REMOVED not allowed`, got)
	})

	t.Run("add attribute", func(t *testing.T) {
		p := (&sanitize.PolicyBuilder{
			Allow: sanitize.Filter{
				"a": {"href": sanitize.AnyValue, "rel": sanitize.AnyValue},
			},
			URIs: policies.NewURIs(),
			ModifyAttributes: sanitize.Modifier{
				"a": {func(_ string, attrs *[]html.Attribute) {
					sanitize.SetAttribute(attrs, "rel", "nofollow")
				}},
			},
		}).MustBuild()
		got := p.SanitizeString(`prefix <a href="/foo">link text</a> suffix`)
		testutil.Equal(t, `prefix <a href="/foo" rel="nofollow">link text</a> suffix`, got)

		// Existing user-supplied attribute must not shadow SetAttribute.
		got = p.SanitizeString(`prefix <a href="/foo" rel="opener">link text</a> suffix`)
		testutil.Equal(t, `prefix <a href="/foo" rel="nofollow">link text</a> suffix`, got)
	})

	t.Run("must after filter", func(t *testing.T) {
		p := (&sanitize.PolicyBuilder{
			Allow: sanitize.Filter{
				"a": sanitize.NoAttributes,
			},
			Must: sanitize.Filter{
				"a": {"href": sanitize.AnyValue},
			},
			URIs: policies.NewURIs(),
		}).MustBuild()
		got := p.SanitizeString(`prefix <a href="javascript:foo()">link text</a> suffix`)
		testutil.Equal(t, `prefix link text suffix`, got)
	})

	t.Run("must before filter", func(t *testing.T) {
		p := (&sanitize.PolicyBuilder{
			Allow: sanitize.Filter{
				"a": sanitize.NoAttributes,
			},
			Must: sanitize.Filter{
				"a": {"href": sanitize.AnyValue},
			},
			URIs: policies.NewURIs(),
		}).MustBuild()
		got := p.SanitizeString(`prefix <a>link text</a> suffix`)
		testutil.Equal(t, `prefix link text suffix`, got)
	})

	t.Run("must yes", func(t *testing.T) {
		p := (&sanitize.PolicyBuilder{
			Allow: sanitize.Filter{
				"a": sanitize.NoAttributes,
			},
			Must: sanitize.Filter{
				"a": {"href": sanitize.AnyValue},
			},
			URIs: policies.NewURIs(),
		}).MustBuild()
		got := p.SanitizeString(`prefix <a href="https://foo.bar">link text</a> suffix`)
		testutil.Equal(t, `prefix <a href="https://foo.bar">link text</a> suffix`, got)
	})

	t.Run("must does not implicitly allow tag", func(t *testing.T) {
		p := (&sanitize.PolicyBuilder{
			Must: sanitize.Filter{
				"a": {"href": sanitize.AnyValue},
			},
			URIs: policies.NewURIs(),
		}).MustBuild()
		got := p.SanitizeString(`prefix <a href="https://foo.bar">link text</a> suffix`)
		testutil.Equal(t, `prefix link text suffix`, got)
	})

	t.Run("styles", func(t *testing.T) {
		p := (&sanitize.PolicyBuilder{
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
		}).MustBuild()
		got := p.SanitizeString(`<b style="color:red">text</b><u style="color:blue">text</u>`)
		testutil.Equal(t, `<b>text</b><u style="color: blue">text</u>`, got)
	})

	t.Run("duplicate style attributes cannot bypass Style", func(t *testing.T) {
		p := (&sanitize.PolicyBuilder{
			Allow: sanitize.Filter{
				"b": sanitize.NoAttributes,
				"u": sanitize.NoAttributes,
			},
			Style: func(_ sanitize.TagName, style sanitize.StyleToken) bool {
				return style.Property == "color"
			},
		}).MustBuild()
		got := p.SanitizeString(`<b style="position: fixed" style="color: red">text</b>`)
		testutil.Equal(t, `<b>text</b>`, got)

		got = p.SanitizeString(`<u style="color: blue; position: fixed" style="position: absolute">text</u>`)
		testutil.Equal(t, `<u style="color: blue">text</u>`, got)
	})

	t.Run("foreign content namespace isolation", func(t *testing.T) {
		p := (&sanitize.PolicyBuilder{
			Allow: sanitize.Filter{
				"p":      sanitize.NoAttributes,
				"br":     sanitize.NoAttributes,
				"wbr":    sanitize.NoAttributes,
				"a":      {"href": sanitize.AnyValue},
				"iframe": {"src": sanitize.AnyValue},
			},
			URIs: policies.NewURIs(),
		}).MustBuild()
		// Void element with children inside <svg> (non-breakout tag <wbr>) must not cause html.Render to fail and wipe output.
		got := p.SanitizeString(`<p>before</p><svg><wbr>inside</wbr></svg><p>after</p>`)
		testutil.Equal(t, `<p>before</p><p>after</p>`, got)

		// HTML5 foreign-content breakout tag <br> exits <svg> into HTML safely.
		got = p.SanitizeString(`<p>before</p><svg><br>inside</br></svg><p>after</p>`)
		testutil.Equal(t, `<p>before</p><br/>inside<br/><p>after</p>`, got)

		// Foreign elements sharing HTML tag names must not be promoted into HTML.
		got = p.SanitizeString(`<p>ok</p><svg><a href="https://example.com">link</a></svg><math><mtext><p>math</p></mtext></math>`)
		testutil.Equal(t, `<p>ok</p>`, got)

		// Nested SVG iframe must not survive into HTML; <p> breaks out of <svg> into HTML.
		got = p.SanitizeString(`<svg><iframe src="https://example.com"><iframe src="https://example.com"></iframe><p>breakout</p></iframe></svg><p>safe</p>`)
		testutil.Equal(t, `<p>breakout</p><p>safe</p>`, got)

		got = p.SanitizeString(`<svg><iframe src="https://example.com"><iframe src="https://example.com"></iframe></iframe></svg><p>safe</p>`)
		testutil.Equal(t, `<p>safe</p>`, got)
	})

	t.Run("allowed literal-child rawtext elements strip children and never emit plaintext", func(t *testing.T) {
		p := (&sanitize.PolicyBuilder{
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
		}).MustBuild()
		testutil.Equal(t, `<iframe src="https://example.com"></iframe>`, p.SanitizeString(`<iframe src="https://example.com"><b>fallback</b></iframe>`))
		testutil.Equal(t, `<noscript></noscript>`, p.SanitizeString(`<noscript><img src=x onerror=alert(1)></noscript>`))
		testutil.Equal(t, `<noembed></noembed>`, p.SanitizeString(`<noembed><img src=x></noembed>`))
		testutil.Equal(t, `<noframes></noframes>`, p.SanitizeString(`<noframes><img src=x></noframes>`))
		testutil.Equal(t, `<script></script>`, p.SanitizeString(`<script>alert(1)</script>`))
		testutil.Equal(t, `<style></style>`, p.SanitizeString(`<style>body{display:none}</style>`))
		testutil.Equal(t, `<xmp></xmp>`, p.SanitizeString(`<xmp><img src=x></xmp>`))
		// <plaintext> is never emitted unclosed; its text is HTML-escaped.
		testutil.Equal(t, `<p>before</p>&lt;b&gt;after&lt;/b&gt;`, p.SanitizeString(`<p>before</p><plaintext><b>after</b>`))
	})

	t.Run("PolicyBuilder.Style filters style without Allow style entry", func(t *testing.T) {
		p := (&sanitize.PolicyBuilder{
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
		}).MustBuild()
		testutil.Equal(t, `<span style="color: red">ok</span>`, p.SanitizeString(`<span style="color: red; position: fixed">ok</span>`))
		testutil.Equal(t, `<b>drop</b>`, p.SanitizeString(`<b style="color: green">drop</b>`))
		testutil.Equal(t, `<span>drop</span>`, p.SanitizeString(`<span style="color: red !important">drop</span>`))
	})

	t.Run("MaxDepth fails closed on deeply nested DOM", func(t *testing.T) {
		p := (&sanitize.PolicyBuilder{
			Allow:    sanitize.Filter{"div": sanitize.NoAttributes},
			MaxDepth: 5,
		}).MustBuild()
		okHTML := strings.Repeat("<div>", 5) + "ok" + strings.Repeat("</div>", 5)
		testutil.Equal(t, okHTML, p.SanitizeString(okHTML))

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
		testutil.NoError(t, err)
		testutil.Equal(t, "", out.String())
		testutil.Equal(t, "sanitize", gotMsg)
		testutil.True(t, gotErr != nil)
	})

	t.Run("Build rejects nil builder and nil AttributeFilter", func(t *testing.T) {
		var nilB *sanitize.PolicyBuilder
		_, err := nilB.Build()
		testutil.True(t, err != nil)

		_, err = (&sanitize.PolicyBuilder{
			Allow: sanitize.Filter{"a": {"href": nil}},
		}).Build()
		testutil.True(t, err != nil)

		_, err = (&sanitize.PolicyBuilder{
			Allow: sanitize.Filter{sanitize.AllTags: {"id": nil}},
		}).Build()
		testutil.True(t, err != nil)

		_, err = (&sanitize.PolicyBuilder{
			Allow: sanitize.Filter{"a": sanitize.NoAttributes},
			Must:  sanitize.Filter{"a": {"href": nil}},
		}).Build()
		testutil.True(t, err != nil)
	})

	t.Run("MustBuild returns policy and panics on invalid builder", func(t *testing.T) {
		p := (&sanitize.PolicyBuilder{
			Allow: sanitize.Filter{"b": sanitize.NoAttributes},
		}).MustBuild()
		testutil.Equal(t, `<b>ok</b>`, p.SanitizeString(`<b>ok</b>`))

		var panicked bool
		func() {
			defer func() {
				if recover() != nil {
					panicked = true
				}
			}()
			(&sanitize.PolicyBuilder{
				Allow: sanitize.Filter{"B": sanitize.NoAttributes},
			}).MustBuild()
		}()
		testutil.True(t, panicked)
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
			testutil.True(t, err != nil)
		}

		uUpper := policies.NewURIs()
		uUpper.AllowSchemes["HTTPS"] = nil
		_, err := (&sanitize.PolicyBuilder{URIs: uUpper}).Build()
		testutil.True(t, err != nil)

		uEmpty := policies.NewURIs()
		uEmpty.AllowSchemes[""] = nil
		_, err = (&sanitize.PolicyBuilder{URIs: uEmpty}).Build()
		testutil.True(t, err != nil)
	})

	t.Run("PolicyBuilder.Clone and Build isolate mutable maps, slices, and URIs", func(t *testing.T) {
		var nilB *sanitize.PolicyBuilder
		testutil.True(t, nilB.Clone() == nil)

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
		built := orig.MustBuild()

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
		testutil.Equal(t, `<a href="/local">ok</a>`, built.SanitizeString(`<a href="/local">ok</a>`))
		testutil.Equal(t, `no`, built.SanitizeString(`<a href="http://example.com">no</a>`))
		testutil.Equal(t, `text`, built.SanitizeString(`<div>text</div>`))

		// Cloned builder must remain unaffected by orig's mutations and vice versa.
		testutil.Equal(t, true, cp.URIs.(*policies.URIs).BlockRelative)
		_, cpHasHTTP := cp.URIs.(*policies.URIs).AllowSchemes["http"]
		testutil.Equal(t, false, cpHasHTTP)
		_, origHasRel := orig.Allow["a"]["rel"]
		testutil.Equal(t, false, origHasRel)
		_, origHasMustA := orig.Must["a"]
		testutil.Equal(t, true, origHasMustA)
		testutil.Equal(t, 1, len(orig.ModifyAttributes["a"]))
		testutil.Equal(t, 64, cp.MaxDepth)
	})

	t.Run("SetAttribute handles namespaces and duplicates", func(t *testing.T) {
		sanitize.SetAttribute(nil, "a", "b") // must not panic
		attrs := []html.Attribute{
			{Key: "rel", Val: "opener"},
			{Key: "href", Val: "/x"},
			{Key: "rel", Val: "dup"},
		}
		sanitize.SetAttribute(&attrs, "rel", "nofollow")
		testutil.Equal(t, []html.Attribute{
			{Key: "rel", Val: "nofollow"},
			{Key: "href", Val: "/x"},
		}, attrs)

		sanitize.SetAttribute(&attrs, "xlink:href", "https://example.com")
		testutil.Equal(t, html.Attribute{Namespace: "xlink", Key: "href", Val: "https://example.com"}, attrs[len(attrs)-1])

		// Must also replace HTML-namespace attributes whose Key contains ":" (as parsed by x/net/html).
		htmlAttrs := []html.Attribute{
			{Namespace: "", Key: "xlink:href", Val: "evil"},
		}
		sanitize.SetAttribute(&htmlAttrs, "xlink:href", "https://safe.example")
		testutil.Equal(t, []html.Attribute{{Namespace: "", Key: "xlink:href", Val: "https://safe.example"}}, htmlAttrs)
	})

	t.Run("explicit Remove replacement works for foreign root tags", func(t *testing.T) {
		p := (&sanitize.PolicyBuilder{
			Allow:  sanitize.Filter{"p": sanitize.NoAttributes},
			Remove: map[sanitize.TagName]string{"svg": "[svg]"},
		}).MustBuild()
		got := p.SanitizeString(`<p>a</p><svg><wbr>x</wbr></svg><p>b</p>`)
		testutil.Equal(t, `<p>a</p>[svg]<p>b</p>`, got)
	})
}

func TestPolicy_FilterAdd(t *testing.T) {
	t.Parallel()

	// Nil receiver must not panic.
	var nilPtr *sanitize.Filter
	nilPtr.Add(sanitize.Filter{"b": sanitize.NoAttributes})

	// Merging into nil map initializes it and clones inner maps.
	var f sanitize.Filter
	other := sanitize.Filter{
		"a": {"title": func(v string) bool { return v == "old" }, "class": sanitize.AnyValue},
		"b": sanitize.NoAttributes,
	}
	f.Add(other)
	other["a"]["data-leak"] = sanitize.AnyValue
	_, leaked := f["a"]["data-leak"]
	testutil.Equal(t, false, leaked)

	// Merge overwrites colliding attr, preserves sibling attrs, and preserves existing
	// attrs when the incoming entry is NoAttributes.
	f.Add(sanitize.Filter{
		"a": {"title": func(v string) bool { return v == "new" }, "id": sanitize.AnyValue},
		"c": {"lang": sanitize.AnyValue},
	})
	f.Add(sanitize.Filter{
		"a": sanitize.NoAttributes,
	})
	p := (&sanitize.PolicyBuilder{Allow: f}).MustBuild()
	testutil.Equal(t, `<a class="k" id="i" title="new">ok</a>`, p.SanitizeString(`<a title="new" class="k" id="i">ok</a>`))
	testutil.Equal(t, `<a class="k">no</a>`, p.SanitizeString(`<a title="old" class="k">no</a>`))
	testutil.Equal(t, `<b>hi</b><c lang="en">x</c>`, p.SanitizeString(`<b>hi</b><c lang="en">x</c>`))

	// Existing NoAttributes tag upgrades when incoming map adds attributes.
	f.Add(sanitize.Filter{"b": {"id": sanitize.AnyValue}})
	p2 := (&sanitize.PolicyBuilder{Allow: f}).MustBuild()
	testutil.Equal(t, `<b id="b1">hi</b>`, p2.SanitizeString(`<b id="b1">hi</b>`))
}

func TestPolicy_ModifierAdd(t *testing.T) {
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
	p := b.MustBuild()
	got := p.SanitizeString("<b>text</b>")
	testutil.Equal(t, `<b class="bold" id="b1">text</b>`, got)
}

func TestPolicy_FilterPrecedence(t *testing.T) {
	t.Parallel()

	t.Run("Allow filter not bypassed by AnyValue Must filter", func(t *testing.T) {
		p := (&sanitize.PolicyBuilder{
			Allow: sanitize.Filter{
				"a": {"href": func(v string) bool { return strings.HasPrefix(v, "https://allowed.example/") }},
			},
			Must: sanitize.Filter{
				"a": {"href": sanitize.AnyValue},
			},
			URIs: policies.NewURIs(),
		}).MustBuild()
		testutil.Equal(t, `<a href="https://allowed.example/ok">ok</a>`, p.SanitizeString(`<a href="https://allowed.example/ok">ok</a>`))
		testutil.Equal(t, `no`, p.SanitizeString(`<a href="https://other.example/no">no</a>`))
	})

	t.Run("tag-specific Allow filter not bypassed by AllTags", func(t *testing.T) {
		p := (&sanitize.PolicyBuilder{
			Allow: sanitize.Filter{
				"a":              {"title": func(v string) bool { return v == "safe" }},
				sanitize.AllTags: {"title": sanitize.AnyValue},
			},
		}).MustBuild()
		testutil.Equal(t, `<a title="safe">ok</a>`, p.SanitizeString(`<a title="safe">ok</a>`))
		testutil.Equal(t, `<a>no</a>`, p.SanitizeString(`<a title="other">no</a>`))
	})

	t.Run("tag-specific rule can loosen AllTags filter", func(t *testing.T) {
		p := (&sanitize.PolicyBuilder{
			Allow: sanitize.Filter{
				"a":              {"title": sanitize.AnyValue},
				"b":              sanitize.NoAttributes,
				sanitize.AllTags: {"title": func(v string) bool { return v == "safe" }},
			},
		}).MustBuild()
		testutil.Equal(t, `<a title="other">ok</a>`, p.SanitizeString(`<a title="other">ok</a>`))
		testutil.Equal(t, `<b>no</b>`, p.SanitizeString(`<b title="other">no</b>`))
		testutil.Equal(t, `<b title="safe">ok</b>`, p.SanitizeString(`<b title="safe">ok</b>`))
	})
}

type failingReader struct{ err error }

func (f failingReader) Read([]byte) (int, error) { return 0, f.err }

func TestPolicy_ErrorAndPanicHandling(t *testing.T) {
	t.Parallel()

	t.Run("recovers panic from custom modifier", func(t *testing.T) {
		p := (&sanitize.PolicyBuilder{
			Allow: sanitize.Filter{"b": sanitize.NoAttributes},
			ModifyAttributes: sanitize.Modifier{
				"b": {func(string, *[]html.Attribute) { panic("boom") }},
			},
		}).MustBuild()
		var gotMsg string
		var gotErr error
		var out bytes.Buffer
		err := p.SanitizeInspect(&out, strings.NewReader(`<b>hi</b>`), &sanitize.Inspector{
			OnError: func(msg string, e error) {
				gotMsg = msg
				gotErr = e
			},
		})
		testutil.NoError(t, err)
		testutil.Equal(t, "", out.String())
		testutil.Equal(t, "panic in sanitize", gotMsg)
		testutil.True(t, gotErr != nil)
	})

	t.Run("nil policy and nil dst returns nil destination writer error", func(t *testing.T) {
		var nilP *sanitize.Policy
		err := nilP.SanitizeInspect(nil, strings.NewReader("<b>hi</b>"), nil)
		testutil.True(t, err != nil)
		testutil.Equal(t, "nil destination writer", err.Error())
	})

	t.Run("nil policy, nil errSink, nil src, nil modifier do not panic", func(t *testing.T) {
		var nilP *sanitize.Policy
		testutil.Equal(t, "", nilP.SanitizeString("<b>hi</b>"))

		p := (&sanitize.PolicyBuilder{
			Allow: sanitize.Filter{"b": sanitize.NoAttributes},
			ModifyAttributes: sanitize.Modifier{
				"b": {nil},
			},
		}).MustBuild()
		var out bytes.Buffer
		testutil.NoError(t, p.SanitizeInspect(&out, nil, nil))
		testutil.Equal(t, "", out.String())
		testutil.NoError(t, p.SanitizeInspect(&out, strings.NewReader("<b>hi</b>"), nil))
		testutil.Equal(t, "<b>hi</b>", out.String())
	})

	t.Run("propagates src I/O errors", func(t *testing.T) {
		p := &sanitize.Policy{}
		ioErr := errors.New("read failed")
		var out bytes.Buffer
		err := p.Sanitize(&out, failingReader{err: ioErr})
		testutil.True(t, errors.Is(err, ioErr))
		testutil.Equal(t, "", out.String())
	})

	t.Run("nil dst returns error and default URIs blocks extended URI attrs", func(t *testing.T) {
		p := (&sanitize.PolicyBuilder{
			Allow: sanitize.Filter{
				"iframe":      {"src": sanitize.AnyValue, "srcdoc": sanitize.AnyValue},
				"meta":        {"content": sanitize.AnyValue},
				"portal":      {"src": sanitize.AnyValue},
				"img":         {"dynsrc": sanitize.AnyValue, "lowsrc": sanitize.AnyValue},
				"embed":       {"code": sanitize.AnyValue, "pluginspage": sanitize.AnyValue},
				"param":       {"value": sanitize.AnyValue},
				"div":         {"xml:base": sanitize.AnyValue},
				"a":           {"attributionsrc": sanitize.AnyValue},
				"fencedframe": {"src": sanitize.AnyValue},
				"model":       {"src": sanitize.AnyValue},
			},
		}).MustBuild()
		err := p.Sanitize(nil, strings.NewReader(`<div>hi</div>`))
		testutil.True(t, err != nil)

		got := p.SanitizeString(`<iframe src="https://example.com" srcdoc="<b>x</b>"></iframe><meta content="0;url=javascript:alert(1)"><portal src="https://example.com"></portal><img dynsrc="javascript:alert(1)" lowsrc="https://example.com/a.png"><embed code="x" pluginspage="https://example.com"><param value="https://example.com"><div xml:base="https://evil.com">ok</div><a attributionsrc="https://tracker.example">a</a><fencedframe src="https://example.com"></fencedframe><model src="https://example.com/m.usdz"></model>`)
		testutil.Equal(t, `<iframe></iframe><meta/><portal></portal><img/><embed/><param/><div>ok</div><a>a</a><fencedframe></fencedframe><model></model>`, got)
	})

	t.Run("custom URIs ValidateURI blocks and allows attributes", func(t *testing.T) {
		p := (&sanitize.PolicyBuilder{
			Allow: sanitize.Filter{
				"a": {"href": sanitize.AnyValue, "title": sanitize.AnyValue},
			},
			URIs: customTestURIs{},
		}).MustBuild()
		got := p.SanitizeString(`<a href="https://allowed.example/x" title="ok">ok</a><a href="https://blocked.example/x" title="no">no</a>`)
		testutil.Equal(t, `<a href="https://allowed.example/x" title="ok">ok</a><a title="no">no</a>`, got)
	})

	t.Run("Build rejects style attribute when PolicyBuilder.Style is nil", func(t *testing.T) {
		badBuilders := []*sanitize.PolicyBuilder{
			{Allow: sanitize.Filter{"span": {"style": sanitize.AnyValue}}},
			{Allow: sanitize.Filter{sanitize.AllTags: {"style": sanitize.AnyValue}}},
			{Allow: sanitize.Filter{"span": sanitize.NoAttributes}, Must: sanitize.Filter{"span": {"style": sanitize.AnyValue}}},
		}
		for _, b := range badBuilders {
			_, err := b.Build()
			testutil.True(t, err != nil)
		}

		// Allowing "style" as a tag name (not attribute) remains valid when Style is nil.
		pTag, err := (&sanitize.PolicyBuilder{
			Allow: sanitize.Filter{"style": sanitize.NoAttributes},
		}).Build()
		testutil.NoError(t, err)
		testutil.Equal(t, `<style></style>`, pTag.SanitizeString(`<style>body{display:none}</style>`))

		// Allowing/requiring "style" attribute succeeds when Style is non-nil.
		pAttr, err := (&sanitize.PolicyBuilder{
			Allow: sanitize.Filter{"span": {"style": func(v string) bool { return v == "color: red" }}},
			Must:  sanitize.Filter{"span": {"style": sanitize.AnyValue}},
			Style: func(_ sanitize.TagName, tok sanitize.StyleToken) bool { return tok.Property == "color" },
		}).Build()
		testutil.NoError(t, err)
		testutil.Equal(t, `<span style="color: red">ok</span>`, pAttr.SanitizeString(`<span style="color: red">ok</span>`))
		testutil.Equal(t, `no`, pAttr.SanitizeString(`<span style="color: blue">no</span>`))
	})
}

type customTestURIs struct{}

func (customTestURIs) ValidateURI(tag sanitize.TagName, attr sanitize.AttributeName, val string) (applies bool, ok bool) {
	if tag == "a" && attr == "href" {
		return true, strings.HasPrefix(val, "https://allowed.example/")
	}
	return false, true
}
