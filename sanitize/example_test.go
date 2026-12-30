package sanitize_test

import (
	"bytes"
	"fmt"
	"io"
	"strings"

	"github.com/empijei/go-html-sanitizer/policies"
	"github.com/empijei/go-html-sanitizer/sanitize"
	"golang.org/x/net/html"
)

func ExamplePolicy_SanitizeString() {
	// The zero-value Policy blocks all tags and leaves escaped text.
	var policy sanitize.Policy
	got := policy.SanitizeString(`prefix <a href="javascript:void(0)">link text</a> suffix<!--comment-->`)
	fmt.Println(got)
	// Output:
	// prefix link text suffix
}

func ExamplePolicyBuilder_Build() {
	b := policies.Base()
	b.Allow["b"] = sanitize.NoAttributes
	b.Allow["a"] = sanitize.Attributes{
		"rel": sanitize.AnyValue,
	}
	b.Must["a"] = sanitize.Attributes{
		"href": sanitize.AnyValue,
	}
	b.ModifyAttributes["a"] = []sanitize.AttributeModifier{
		func(_ string, attrs *[]html.Attribute) {
			sanitize.SetAttribute(attrs, "rel", "nofollow")
		},
	}

	policy, err := b.Build()
	if err != nil {
		panic(err)
	}
	fmt.Println(policy.SanitizeString(`<b>Hi</b> <a href="/docs">docs</a> <a>no href</a>`))
	// Output:
	// <b>Hi</b> <a href="/docs" rel="nofollow">docs</a> no href
}

func ExamplePolicyBuilder_style() {
	b := policies.Base()
	b.Allow["span"] = sanitize.NoAttributes
	b.Style = func(_ sanitize.TagName, tok sanitize.StyleToken) bool {
		if tok.Important {
			return false
		}
		return tok.Property == "color" && (tok.Expression == "red" || tok.Expression == "blue")
	}

	policy, err := b.Build()
	if err != nil {
		panic(err)
	}
	fmt.Println(policy.SanitizeString(`<span style="color: blue; position: fixed; background: url(https://evil.example)">ok</span>`))
	// Output:
	// <span style="color: blue">ok</span>
}

func ExamplePolicy_SanitizeInspect() {
	b := policies.Base()
	b.Allow["b"] = sanitize.NoAttributes
	policy, err := b.Build()
	if err != nil {
		panic(err)
	}

	var out bytes.Buffer
	var tr sanitize.Trace
	if err := policy.SanitizeInspect(&out, strings.NewReader(`<b>hi</b><script>alert(1)</script>`), tr.Inspector()); err != nil {
		panic(err)
	}
	fmt.Println("output:", out.String())
	for _, ev := range tr.Events {
		fmt.Println(ev.String())
	}
	// Output:
	// output: <b>hi</b>
	// kept <b>: tag allowed
	// removed <script>: tag in Remove list
}

func ExamplePolicy_Sanitize() {
	policy, err := policies.UserGeneratedContent().Build()
	if err != nil {
		panic(err)
	}
	// Bound untrusted input size before passing it to Sanitize.
	const maxBytes = 1 << 20
	src := io.LimitReader(strings.NewReader(`<b>Hello</b><script>evil()</script>`), maxBytes)
	var dst bytes.Buffer
	if err := policy.Sanitize(&dst, src); err != nil {
		panic(err)
	}
	fmt.Println(dst.String())
	// Output:
	// <b>Hello</b>
}
