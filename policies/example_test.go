package policies_test

import (
	"fmt"
	"maps"
	"net/url"

	"github.com/empijei/go-html-sanitizer/policies"
	"github.com/empijei/go-html-sanitizer/sanitize"
)

func ExampleUserGeneratedContent() {
	p, err := policies.UserGeneratedContent().Build()
	if err != nil {
		panic(err)
	}
	fmt.Println(p.SanitizeString(`<img src="https://example.com/a.png" onerror="alert(1)">`))
	fmt.Println(p.SanitizeString(`<a href="https://example.com">visit</a>`))
	// Output:
	// <img src="https://example.com/a.png" crossorigin="anonymous"/>
	// <a href="https://example.com" rel="nofollow noreferrer ugc" target="_blank">visit</a>
}

func ExampleBase() {
	b := policies.Base()
	maps.Copy(b.Allow, policies.AllowLists())
	b.Allow["a"] = sanitize.Attributes{"href": sanitize.AnyValue}
	b.Must["a"] = sanitize.Attributes{"href": sanitize.AnyValue}

	// Restrict links to a specific host and block relative URLs.
	uris := policies.NewURIs()
	uris.BlockRelative = true
	uris.AllowSchemes = map[string]func(*url.URL) bool{
		"https": func(u *url.URL) bool {
			return u.Hostname() == "example.com"
		},
	}
	b.URIs = uris

	p, err := b.Build()
	if err != nil {
		panic(err)
	}
	fmt.Println(p.SanitizeString(`<ul><li><a href="https://example.com/docs">allowed</a></li><li><a href="https://other.example/x">blocked</a></li><li><a href="/local">rel</a></li></ul>`))
	// Output:
	// <ul><li><a href="https://example.com/docs">allowed</a></li><li>blocked</li><li>rel</li></ul>
}

func ExampleStrict() {
	strict, err := policies.Strict().Build()
	if err != nil {
		panic(err)
	}
	base, err := policies.Base().Build()
	if err != nil {
		panic(err)
	}

	in := `<p>Hello</p><script>alert(1)</script>`
	// Strict unwraps all tags (preserving inner text as escaped text).
	fmt.Println("strict:", strict.SanitizeString(in))
	// Base uses DefaultRemove(), discarding <script> subtrees completely.
	fmt.Println("base:  ", base.SanitizeString(in))
	// Output:
	// strict: Helloalert(1)
	// base:   Hello
}
