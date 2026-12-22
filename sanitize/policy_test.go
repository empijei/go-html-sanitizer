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
					*attrs = append(*attrs, html.Attribute{Key: "rel", Val: "nofollow"})
				}},
			},
		}
		got := p.SanitizeString(`prefix <a href="/foo">link text</a> suffix`)
		tst.Is(`prefix <a href="/foo" rel="nofollow">link text</a> suffix`, got, t)
	})

	t.Run("must after filter", func(t *testing.T) {
		p := &sanitize.Policy{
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
			Must: map[sanitize.TagName]map[sanitize.AttributeName]sanitize.AttributeFilter{
				"a": {"href": nil},
			},
			URIs: policies.NewURIs(),
		}
		got := p.SanitizeString(`prefix <a href="https://foo.bar">link text</a> suffix`)
		tst.Is(`prefix <a href="https://foo.bar">link text</a> suffix`, got, t)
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

	t.Run("allowed iframe strips fallback children", func(t *testing.T) {
		p := &sanitize.Policy{
			Allow: sanitize.Filter{
				"iframe": {"src": nil},
			},
			URIs: policies.NewURIs(),
		}
		got := p.SanitizeString(`<iframe src="https://example.com"><b>fallback</b></iframe>`)
		tst.Is(`<iframe src="https://example.com"></iframe>`, got, t)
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

func TestPolicy_Relax(t *testing.T) {
	tst.Go(t)
	t.Run("basic merge", func(t *testing.T) {
		p1 := &sanitize.Policy{
			Allow: map[sanitize.TagName]map[sanitize.AttributeName]sanitize.AttributeFilter{
				"b": nil,
			},
		}
		p2 := &sanitize.Policy{
			Allow: map[sanitize.TagName]map[sanitize.AttributeName]sanitize.AttributeFilter{
				"i": nil,
			},
		}
		p1.Allow.Relax(p2.Allow)
		got := p1.SanitizeString("<b>bold</b> <i>italic</i>")
		tst.Is("<b>bold</b> <i>italic</i>", got, t)
	})

	t.Run("attribute merge", func(t *testing.T) {
		p1 := &sanitize.Policy{
			Allow: map[sanitize.TagName]map[sanitize.AttributeName]sanitize.AttributeFilter{
				"a": {"href": nil},
			},
			URIs: policies.NewURIs(),
		}
		p2 := &sanitize.Policy{
			Allow: map[sanitize.TagName]map[sanitize.AttributeName]sanitize.AttributeFilter{
				"a": {"title": nil},
			},
		}
		p1.Allow.Relax(p2.Allow)
		got := p1.SanitizeString(`<a href="https://trusted.dev/" title="home">link</a>`)
		tst.Is(`<a href="https://trusted.dev/" title="home">link</a>`, got, t)
	})

	t.Run("filter OR", func(t *testing.T) {
		p1 := &sanitize.Policy{
			Allow: map[sanitize.TagName]map[sanitize.AttributeName]sanitize.AttributeFilter{
				"span": {"class": func(v string) bool { return v == "red" }},
			},
		}
		p2 := &sanitize.Policy{
			Allow: map[sanitize.TagName]map[sanitize.AttributeName]sanitize.AttributeFilter{
				"span": {"class": func(v string) bool { return v == "blue" }},
			},
		}
		p1.Allow.Relax(p2.Allow)
		tst.Is(`<span class="red">red</span>`, p1.SanitizeString(`<span class="red">red</span>`), t)
		tst.Is(`<span class="blue">blue</span>`, p1.SanitizeString(`<span class="blue">blue</span>`), t)
		tst.Is(`<span>green</span>`, p1.SanitizeString(`<span class="green">green</span>`), t)
	})

	t.Run("allow global merge", func(t *testing.T) {
		p1 := &sanitize.Policy{
			Allow: map[sanitize.TagName]map[sanitize.AttributeName]sanitize.AttributeFilter{
				"span": nil,
				sanitize.AllTags: {
					"class": func(v string) bool { return v == "red" },
				},
			},
		}
		p2 := &sanitize.Policy{
			Allow: map[sanitize.TagName]map[sanitize.AttributeName]sanitize.AttributeFilter{
				sanitize.AllTags: {"class": func(v string) bool { return v == "blue" }},
			},
		}
		p1.Allow.Relax(p2.Allow)
		tst.Is(`<span class="red">red</span>`, p1.SanitizeString(`<span class="red">red</span>`), t)
		tst.Is(`<span class="blue">blue</span>`, p1.SanitizeString(`<span class="blue">blue</span>`), t)
	})

	t.Run("modifier chaining", func(t *testing.T) {
		p1 := &sanitize.Policy{
			Allow: map[sanitize.TagName]map[sanitize.AttributeName]sanitize.AttributeFilter{
				"b": {"class": nil, "id": nil},
			},
			ModifyAttributes: map[sanitize.TagName][]sanitize.AttributeModifier{
				"b": {func(_ string, attrs *[]html.Attribute) {
					*attrs = append(*attrs, html.Attribute{Key: "class", Val: "bold"})
				}},
			},
		}
		p2 := &sanitize.Policy{
			Allow: map[sanitize.TagName]map[sanitize.AttributeName]sanitize.AttributeFilter{
				"b": {"class": nil, "id": nil},
			},
			ModifyAttributes: map[sanitize.TagName][]sanitize.AttributeModifier{
				"b": {func(_ string, attrs *[]html.Attribute) {
					*attrs = append(*attrs, html.Attribute{Key: "id", Val: "b1"})
				}},
			},
		}
		p1.Allow.Relax(p2.Allow)
		p1.ModifyAttributes.Add(p2.ModifyAttributes)
		// Should have both modifiers.
		got := p1.SanitizeString("<b>text</b>")
		tst.Is(`<b class="bold" id="b1">text</b>`, got, t)
	})
}

func TestPolicy_Restrict(t *testing.T) {
	tst.Go(t)
	t.Run("basic intersection", func(t *testing.T) {
		p1 := &sanitize.Policy{
			Allow: map[sanitize.TagName]map[sanitize.AttributeName]sanitize.AttributeFilter{
				"b": nil,
				"i": nil,
			},
		}
		p2 := &sanitize.Policy{
			Allow: map[sanitize.TagName]map[sanitize.AttributeName]sanitize.AttributeFilter{
				"i": nil,
			},
		}
		p1.Allow.Restrict(p2.Allow)
		got := p1.SanitizeString("<b>bold</b> <i>italic</i>")
		tst.Is("bold <i>italic</i>", got, t)
	})

	t.Run("filter AND", func(t *testing.T) {
		p1 := &sanitize.Policy{
			Allow: map[sanitize.TagName]map[sanitize.AttributeName]sanitize.AttributeFilter{
				"span": {"class": func(v string) bool { return strings.HasPrefix(v, "text-") }},
			},
		}
		p2 := &sanitize.Policy{
			Allow: map[sanitize.TagName]map[sanitize.AttributeName]sanitize.AttributeFilter{
				"span": {"class": func(v string) bool { return strings.HasSuffix(v, "-red") }},
			},
		}
		p1.Allow.Restrict(p2.Allow)
		tst.Is(`<span class="text-red">red</span>`, p1.SanitizeString(`<span class="text-red">red</span>`), t)
		tst.Is(`<span>text-blue</span>`, p1.SanitizeString(`<span class="text-blue">text-blue</span>`), t)
		tst.Is(`<span>bg-red</span>`, p1.SanitizeString(`<span class="bg-red">bg-red</span>`), t)
	})

	t.Run("allow global intersection", func(t *testing.T) {
		p1 := &sanitize.Policy{
			Allow: map[sanitize.TagName]map[sanitize.AttributeName]sanitize.AttributeFilter{
				"span":           nil,
				sanitize.AllTags: {"class": func(v string) bool { return strings.HasPrefix(v, "text-") }},
			},
		}
		p2 := &sanitize.Policy{
			Allow: map[sanitize.TagName]map[sanitize.AttributeName]sanitize.AttributeFilter{
				"span":           nil,
				sanitize.AllTags: {"class": func(v string) bool { return strings.HasSuffix(v, "-red") }},
			},
		}
		p1.Allow.Restrict(p2.Allow)
		tst.Is(`<span class="text-red">red</span>`, p1.SanitizeString(`<span class="text-red">red</span>`), t)
		tst.Is(`<span>text-blue</span>`, p1.SanitizeString(`<span class="text-blue">text-blue</span>`), t)
	})

	t.Run("drops attributes absent from other filter", func(t *testing.T) {
		p1 := &sanitize.Policy{
			Allow: sanitize.Filter{
				"a": {"href": nil, "title": nil, "rel": nil},
			},
			URIs: policies.NewURIs(),
		}
		p2 := &sanitize.Policy{
			Allow: sanitize.Filter{
				"a": {"href": nil},
			},
		}
		p1.Allow.Restrict(p2.Allow)
		got := p1.SanitizeString(`<a href="https://example.com" title="drop" rel="nofollow">link</a>`)
		tst.Is(`<a href="https://example.com">link</a>`, got, t)

		// Restricting against nil attribute map strips all attributes on that tag.
		p1.Allow.Restrict(sanitize.Filter{"a": nil})
		got = p1.SanitizeString(`<a href="https://example.com">link</a>`)
		tst.Is(`<a>link</a>`, got, t)
	})

	t.Run("nil filter restricted by non-nil filter does not panic", func(t *testing.T) {
		p1 := &sanitize.Policy{
			Allow: sanitize.Filter{
				"span": {"class": nil},
			},
		}
		p2 := &sanitize.Policy{
			Allow: sanitize.Filter{
				"span": {"class": func(v string) bool { return v == "ok" }},
			},
		}
		p1.Allow.Restrict(p2.Allow)
		tst.Is(`<span class="ok">x</span>`, p1.SanitizeString(`<span class="ok">x</span>`), t)
		tst.Is(`<span>x</span>`, p1.SanitizeString(`<span class="bad">x</span>`), t)
	})
}

func TestPolicy_RelaxNilTagMap(t *testing.T) {
	tst.Go(t)
	p := &sanitize.Policy{
		Allow: sanitize.Filter{
			"div": nil,
		},
	}
	p.Allow.Relax(sanitize.Filter{
		"div": {"class": func(v string) bool { return v == "card" }},
	})
	tst.Is(`<div class="card">ok</div>`, p.SanitizeString(`<div class="card">ok</div>`), t)
	tst.Is(`<div>no</div>`, p.SanitizeString(`<div class="other">no</div>`), t)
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

	t.Run("default URIs policy blocks iframe srcdoc", func(t *testing.T) {
		p := &sanitize.Policy{
			Allow: sanitize.Filter{
				"iframe": {"src": nil, "srcdoc": nil},
			},
		}
		got := p.SanitizeString(`<iframe src="https://example.com" srcdoc="<b>x</b>"></iframe>`)
		tst.Is(`<iframe></iframe>`, got, t)
	})
}
