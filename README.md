# Go HTML sanitizer

[![Go Reference](https://pkg.go.dev/badge/github.com/empijei/go-html-sanitizer.svg)](https://pkg.go.dev/badge/github.com/empijei/go-html-sanitizer)
[![Go Report Card](https://goreportcard.com/badge/github.com/empijei/go-html-sanitizer)](https://goreportcard.com/report/github.com/empijei/go-html-sanitizer)

A DOM-based Go HTML sanitizer. If you allow users to provide arbitrary inputs that
you render in your web page, you likely need this sanitizer.

## Table of Contents

- [Overview](#overview)
- [Installation](#installation)
- [Usage](#usage)
  - [Safe Markup Allowlist](#safe-markup-allowlist)
  - [Strict Mode](#strict-mode)
  - [Custom Policies](#custom-policies)
- [Advanced Features](#advanced-features)
  - [Style Attribute Sanitization](#style-attribute-sanitization)
  - [Inspection and Error Handling](#inspection-and-error-handling)
- [Threat Model and Security](#threat-model-and-security)
- [Comparison](#comparison)
  - [Features](#features)
  - [Performance](#performance)
- [Playground](#playground)

## Overview

This sanitizer allows to declare policies that mutate user-provided HTML into trusted
markup that can safely be embedded into a web page.

Unlike other available sanitizers, it understands the DOM instead of just tokenizing
HTML as a string.

This is the safest (and possibly the only safe way) to sanitize HTML.

Broken or unbalanced inputs will still yield correct HTML as an output,
ruling out a broader spectrum of attack vectors due to parsing differentials or early tag termination.

For example, let's say you have an HTML template such as the following:

```html
<div class="user-content">{{.UserContent}}</div>
```

With other sanitizers, inputs like `</div>_injection_` would break out of the `user-content` class
and potentially inject markup where you don't intend users to be able to do so:

```html
<div class="user-content"></div>_injection_</div>
```

This sanitizer prevents such attacks transforming the result as follows:

```html
<div class="user-content">_injection_</div>
```

## Installation

```bash
go get github.com/empijei/go-html-sanitizer
```

## Usage

The simplest way to use it is to leverage the builtin policies.

### Safe Markup Allowlist

```go
import "github.com/empijei/go-html-sanitizer/policies"

// The UserGeneratedContent builder comes with generally safe allowlists such as
// text formatting, tables, and images, while blocking scripts, event handlers,
// dangerous tags, and inline styles.
//
// Customize the builder as needed, then call Build() to obtain an immutable,
// concurrency-safe Policy.
var ugcp = func() *sanitize.Policy {
	p, err := policies.UserGeneratedContent().Build()
	if err != nil {
		panic(err)
	}
	return p
}()

func Sanitize(untrusted string) (trusted string) {
	return ugcp.SanitizeString(untrusted)
}
```

Example user-generated content policy effects:

| Title                                           | Input                                          | Output                                                     |
| :---------------------------------------------- | :--------------------------------------------- | :--------------------------------------------------------- |
| Removes event handlers, adds privacy attributes | `<img src=x onerror=alert(1)></img>`           | `<img src="x" crossorigin="anonymous"/>`                   |
| Allows harmless tags                            | `<h1>Test</h1>`                                | `<h1>Test</h1>`                                            |
| Balances tags                                   | `<u>These tags <i> are not </u> balanced </i>` | `<u>These tags <i> are not </i></u><i> balanced </i>`      |
| Removes orphaned tags                           | `</div> This closing tag is orphaned...`       | ` This closing tag is orphaned...`                         |
| Strips duplicated attributes                    | `<a href="a" href="b">duplicated</a>`          | `<a href="a" rel="nofollow noreferrer ugc">duplicated</a>` |

### Strict Mode

The zero-value `Policy` (or `policies.Strict().Build()`) is the strictest policy, blocking all tags and markup:

```go
import "github.com/empijei/go-html-sanitizer/sanitize"

var policy = &sanitize.Policy{} // Nothing is allowed

func Example() {
	got := policy.SanitizeString(`prefix <a href="javascript:void(0)">link text</a>` +
		` suffix<!--comment-->`)
	fmt.Println(got) // prefix link text suffix
}
```

### Custom Policies

Start custom policies from `policies.Base()` (which pre-configures safe URI validation and `policies.DefaultRemove()`), configure `Allow`, `Must`, `Style`, and `ModifyAttributes`, and call `Build()` to compile an immutable `*sanitize.Policy`:

- Use `sanitize.NoAttributes` to allow a tag with no attributes.
- Use `sanitize.AnyValue` to allow any value for an attribute (subject to `URIs` checks); `Build()` rejects `nil` `AttributeFilter` entries so omitted filters never fail open.
- Use `sanitize.Attributes` as a shorthand for `map[sanitize.AttributeName]sanitize.AttributeFilter`.

```go
import (
	"github.com/empijei/go-html-sanitizer/policies"
	"github.com/empijei/go-html-sanitizer/sanitize"
	"golang.org/x/net/html"
)

func buildPolicy() (*sanitize.Policy, error) {
	b := policies.Base()
	b.Allow["b"] = sanitize.NoAttributes
	b.Allow["a"] = sanitize.Attributes{
		"rel": sanitize.AnyValue, // Optionally allow "a.rel".
	}
	b.Must["a"] = sanitize.Attributes{
		"href": sanitize.AnyValue, // Require "a.href" on allowed "a" tags.
	}
	b.ModifyAttributes["a"] = []sanitize.AttributeModifier{
		func(_ string, attrs *[]html.Attribute) {
			// Always set a.rel to nofollow (replacing any user-supplied rel).
			sanitize.SetAttribute(attrs, "rel", "nofollow")
		},
	}
	return b.Build()
}

func Example() {
	policy, err := buildPolicy()
	if err != nil {
		panic(err)
	}
	got := policy.SanitizeString(`prefix <a href="/foo">link text</a> suffix`)
	fmt.Println(got) // prefix <a href="/foo" rel="nofollow">link text</a> suffix
}
```

Please see the full policy documentation [on pkg.go.dev](https://pkg.go.dev/github.com/empijei/go-html-sanitizer/sanitize#PolicyBuilder).

## Advanced Features

### Style Attribute Sanitization

`PolicyBuilder.Style` tokenizes inline CSS and allows fine-grained filtering on both property names and expressions without adding `"style"` to `Allow`:

```go
safeColor := match.WordsToLower("red", "green", "blue", "black", "white").Matcher()
safeSize := match.Combine(match.NonNegativeIntBetween(8, 72), match.Exact("px")).Matcher()

b := policies.Base()
b.Allow["span"] = sanitize.NoAttributes
b.Style = func(tag sanitize.TagName, style sanitize.StyleToken) (keep bool) {
	if style.Important {
		return false // Disallow !important
	}
	switch style.Property {
	case "color":
		return safeColor(style.Expression)
	case "font-size":
		return safeSize(style.Expression)
	}
	return false
}
policy, err := b.Build()
```

Always validate `style.Expression` in addition to `style.Property` to prevent UI redressing, clickjacking overlays, or rendering DoS. Please see the full policy documentation [on pkg.go.dev](https://pkg.go.dev/github.com/empijei/go-html-sanitizer/sanitize#PolicyBuilder).

### Inspection and Error Handling

By default, for security reasons, the sanitizer never returns an error and never panics,
even if user-provided modifiers or matchers panic.

If something goes wrong it returns the empty string.

To observe errors in production or trace every keep/drop/modify
decision while debugging, pass a `*sanitize.Inspector` to `SanitizeInspect`:

```go
// Production error logging (OnEvent is nil -> zero per-node overhead):
err := policy.SanitizeInspect(dst, src, &sanitize.Inspector{
	OnError: func(msg string, err error) {
		log.Printf("Sanitizer error [%s]: %v", msg, err)
	},
})

// Debug mode: collect every keep/drop/unwrap/remove/modify/style decision:
var tr sanitize.Trace
err = policy.SanitizeInspect(dst, src, tr.Inspector())
fmt.Print(tr.String())
```

## Threat Model and Security

This library is designed to protect against Cross-Site Scripting (XSS) and other HTML-based attacks by:

1.  **DOM-based Parsing**: It uses `golang.org/x/net/html` to parse HTML into a DOM tree. This eliminates "mutation XSS" (mXSS) caused by differences between how a sanitizer and a browser parse HTML or content injection due to unbalanced tags.
2.  **Strict Allowlisting**: By default, everything is forbidden. You must explicitly allow tags and attributes.
3.  **URI Validation**: It provides helpers to ensure `href`, `src`, and other URI-containing attributes use safe protocols (e.g., forbidding `javascript:` or `http:`).
4.  **Attribute Normalization**: It removes duplicated attributes, prefixes user-supplied IDs and DOM-clobbering `name` attributes (`user-content-`) in `UserGeneratedContent()` to prevent DOM clobbering, and can automatically add security-hardening attributes like `rel="nofollow noreferrer ugc"`.
5.  **Namespace & Rawtext Isolation**: Foreign-content subtrees (`<svg>`, `<math>`) are dropped rather than promoted into the HTML namespace, literal-child rawtext elements strip their children when allowed, and `<plaintext>` is never emitted.
6.  **Depth Limiting**: DOM traversal is iterative and enforces `Policy.MaxDepth` (defaulting to `sanitize.DefaultMaxDepth`) to prevent stack exhaustion from deeply nested inputs.

**Embedding Context**: Sanitization always parses inputs as an HTML fragment in a `<body>` context. The sanitized output is only safe to embed directly as HTML children inside a standard `<body>` flow container (such as `<div>` or `<span>`). Do **not** embed sanitized output inside HTML attributes, `<svg>`, `<math>`, `<table>`, `<select>`, `<script>`, `<style>`, `<textarea>`, `<title>`, or `<noscript>` elements.

**Relative URLs & Same-Origin Cookies**: `policies.NewURIs()` allows relative URLs by default (`BlockRelative: false`). Note that `crossorigin="anonymous"` uses Fetch credentials mode `same-origin`, so browsers still send cookies on same-origin requests (e.g. `<img src="/logout">`). Set `BlockRelative = true` (and restrict hosts in `AllowSchemes`) if your application has GET endpoints with side effects on the same origin.

**Note**: While `Policy.MaxDepth` prevents deep-nesting stack exhaustion, this library does not limit total input size. Always bound the size of untrusted inputs (e.g. with `io.LimitReader` or `http.MaxBytesReader`) before passing them to the sanitizer.

## Comparison

### Features

| Feature                              | BlueMonday | Sanitize |
| :----------------------------------- | :--------: | :------: |
| Customizable policies                |     ✅     |    ✅    |
| Strips harmful attributes            |     ✅     |    ✅    |
| Strips harmful tags                  |     ✅     |    ✅    |
| Adds security and privacy attributes |     ✅     |    ✅    |
| Customizable attribute modifiers     |     ❌     |    ✅    |
| Balances tags                        |     ❌     |    ✅    |
| Removes spurious tags                |     ❌     |    ✅    |
| Removes duplicated attributes        |     ❌     |    ✅    |
| Removes invalid HTML tags            |     ❌     |    ✅    |
| Fast, unambiguous matchers           |     ❌     |    ✅    |
| Arbitrary Go code for policies       |     ❌     |    ✅    |
| Style attribute tokenizer            |     ❌     |    ✅    |

### Performance

**Summary**: While Sanitize offers a safer, more customizable API that performs better with medium
and large inputs, bluemonday is slightly faster and uses slightly less memory
(albeit with more allocations) with very small inputs.

Evaluated on a Apple M4 Pro CPU.

| Inputs | Size  |
| ------ | ----- |
| Large  | 14 MB |
| Medium | 14 KB |
| Small  | 1 KB  |

### Time per operation

~6% Faster (slightly slower on small inputs).

| Input   | BlueMonday | Sanitize | Sanitize VS BlueMonday |
| ------- | ---------- | -------- | ---------------------- |
| Large   | 215.6m     | 190.9m   | -11.46%                |
| Medium  | 149.9µ     | 136.3µ   | -9.07%                 |
| Small   | 12.33µ     | 12.78µ   | +3.62%                 |
| geomean | 735.9µ     | 692.7µ   | -5.86%                 |

### Bytes allocated per operation

~38% More memory used (higher cost on small inputs, less impactful on large inputs).

| Input   | BlueMonday | Sanitize | Sanitize VS BlueMonday |
| ------- | ---------- | -------- | ---------------------- |
| Large   | 145.8Mi    | 166.3Mi  | +14.03%                |
| Medium  | 120.5Ki    | 145.0Ki  | +20.37%                |
| Small   | 9.516Ki    | 18.167Ki | +90.92%                |
| geomean | 555.3Ki    | 765.5Ki  | +37.87%                |

### Allocations per operation

~55% Fewer allocations (always allocates fewer times).

| Input   | BlueMonday | Sanitize | Sanitize VS BlueMonday |
| ------- | ---------- | -------- | ---------------------- |
| Large   | 5.067M     | 1.901M   | -62.48%                |
| Medium  | 3.370k     | 1.382k   | -58.99%                |
| Small   | 304.0      | 176.0    | -42.11%                |
| geomean | 17.32k     | 7.733k   | -55.34%                |

## Playground

This module comes with a playground (`go run ./playground`) that allows you to
experiment with your policy to see how it works, and compare it with tokenizer-based
sanitizers like bluemonday.

![Screenshot of the playground showing a simple HTML payload](./playground.jpg)
