# Go HTML sanitizer

[![Go Reference](https://pkg.go.dev/badge/github.com/empijei/go-html-sanitizer.svg)](https://pkg.go.dev/badge/github.com/empijei/go-html-sanitizer)

A DOM-based Go HTML sanitizer. If you allow users to provide arbitrary inputs that
you render in your web page, you likely need this sanitizer.

## Table of Contents

- [Overview](#overview)
- [Packages](#packages)
- [Installation](#installation)
- [Usage](#usage)
  - [Safe Markup Allowlist](#safe-markup-allowlist)
  - [Strict Mode vs. Base](#strict-mode-vs-base)
  - [Custom Policies](#custom-policies)
  - [Streaming and Byte Slices](#streaming-and-byte-slices)
- [Advanced Features](#advanced-features)
  - [URI Validation](#uri-validation)
  - [Attribute Matchers](#attribute-matchers)
  - [Style Attribute Sanitization](#style-attribute-sanitization)
  - [Inspection and Error Handling](#inspection-and-error-handling)
- [Threat Model and Security](#threat-model-and-security)
- [Comparison](#comparison)
  - [Features](#features)
  - [Performance](#performance)
- [Playground](#playground)

## Overview

This library lets you declare policies that transform untrusted, user-provided HTML into
trusted markup that can safely be embedded into a web page.

Unlike token-based sanitizers, it parses input into a DOM tree instead of scanning HTML
as a flat stream of tokens.

This is the safest (and possibly only safe) way to sanitize HTML.

Broken or unbalanced inputs still yield well-formed HTML, ruling out a wide range of
attack vectors caused by parsing differentials or premature tag termination.

For example, suppose you have an HTML template like this:

```html
<div class="user-content">{{.UserContent}}</div>
```

With token-based sanitizers, an input like `</div>_injection_` can break out of the
`user-content` container and inject markup into the surrounding page:

```html
<div class="user-content"></div>_injection_</div>
```

This sanitizer prevents such attacks by transforming the result into:

```html
<div class="user-content">_injection_</div>
```

## Packages

| Package | Description |
| :------ | :---------- |
| [`sanitize`](https://pkg.go.dev/github.com/empijei/go-html-sanitizer/sanitize) | Core `PolicyBuilder`, compiled `Policy`, inline CSS `StyleFilter`, and `Inspector`/`Trace` debugging APIs. |
| [`policies`](https://pkg.go.dev/github.com/empijei/go-html-sanitizer/policies) | Ready-to-use builders (`UserGeneratedContent`, `Base`, `Strict`), composable allowlist helpers, `URIs` validator, and security modifiers. |
| [`match`](https://pkg.go.dev/github.com/empijei/go-html-sanitizer/match) | Linear-time, non-backtracking (ReDoS-proof) string matchers for attribute and CSS values. |
| [`match/attr`](https://pkg.go.dev/github.com/empijei/go-html-sanitizer/match/attr) | Prebuilt matchers for common HTML attribute formats (`Dir`, `Lang`, `ID`, `Rel`, `TimeISO8601`, etc.). |
| [`match/uriattrs`](https://pkg.go.dev/github.com/empijei/go-html-sanitizer/match/uriattrs) | Canonical table and classification of HTML attributes that carry URIs or URI lists (`Lookup`, `Kind`, `AllTargets`). |
| `fuzzers` | Security fuzz targets verifying XSS, mXSS, URI/srcset smuggling, and CSS sanitization invariants. |
| `playground` | Local web UI to test policies interactively and compare output with bluemonday. |

## Installation

```bash
go get github.com/empijei/go-html-sanitizer
```

## Usage

The simplest way to get started is to build one of the preconfigured policy builders from
`policies`. Build a `*sanitize.Policy` once at startup—compiled policies are immutable
and safe for concurrent use across goroutines.

### Safe Markup Allowlist

```go
import (
	"github.com/empijei/go-html-sanitizer/policies"
	"github.com/empijei/go-html-sanitizer/sanitize"
)

// UserGeneratedContent comes with safe allowlists for text formatting, lists,
// links, tables, and images, while blocking scripts, event handlers, dangerous
// tags, http:// URLs, and inline styles.
//
// Customize the builder as needed, then call MustBuild() (or Build() to handle
// errors explicitly) to obtain an immutable, concurrency-safe *sanitize.Policy.
var ugcp = policies.UserGeneratedContent().MustBuild()

func Sanitize(untrusted string) (trusted string) {
	return ugcp.SanitizeString(untrusted)
}
```

Example `UserGeneratedContent()` effects:

| Behavior                                        | Input                                          | Output                                                                                      |
| :---------------------------------------------- | :--------------------------------------------- | :------------------------------------------------------------------------------------------ |
| Removes event handlers, adds privacy attributes | `<img src=x onerror=alert(1)></img>`           | `<img src="x" crossorigin="anonymous"/>`                                                    |
| Allows harmless tags                            | `<h1>Test</h1>`                                | `<h1>Test</h1>`                                                                             |
| Balances tags                                   | `<u>These tags <i> are not </u> balanced </i>` | `<u>These tags <i> are not </i></u><i> balanced </i>`                                       |
| Removes orphaned tags                           | `</div> This closing tag is orphaned...`       | ` This closing tag is orphaned...`                                                          |
| Strips duplicated attributes                    | `<a href="a" href="b">duplicated</a>`          | `<a href="a" rel="nofollow noreferrer ugc">duplicated</a>`                                  |
| Hardens external links                          | `<a href="https://example.com">visit</a>`      | `<a href="https://example.com" rel="nofollow noreferrer ugc" target="_blank">visit</a>`     |

### Strict Mode vs. Base

The zero-value `sanitize.Policy` (or `policies.Strict().Build()`) blocks all tags and
attributes, leaving only escaped text:

```go
import (
	"fmt"

	"github.com/empijei/go-html-sanitizer/sanitize"
)

var policy = &sanitize.Policy{} // Nothing is allowed

func Example() {
	got := policy.SanitizeString(`prefix <a href="javascript:void(0)">link text</a>` +
		` suffix<!--comment-->`)
	fmt.Println(got) // prefix link text suffix
}
```

Note the difference between **unwrapping** (omitting a tag from `Allow`) and **removing**
(adding a tag to `Remove`):

- `&sanitize.Policy{}` / `policies.Strict()` leaves `Remove` empty, so `<script>alert(1)</script>`
  is unwrapped to the harmless escaped text `alert(1)`.
- `policies.Base()` pre-populates `Remove` with `policies.DefaultRemove()`, which discards
  dangerous or non-visual subtrees (`<script>`, `<style>`, `<template>`, `<svg>`, `<math>`,
  etc.) completely, turning `<script>alert(1)</script>` into `""`.

### Custom Policies

Start custom policies from `policies.Base()` (which pre-configures `policies.NewURIs()` and
`policies.DefaultRemove()`), configure `Allow`, `Must`, `Remove`, `Style`, and
`ModifyAttributes`, and call `Build()` to compile an immutable `*sanitize.Policy`:

- Use `sanitize.NoAttributes` to allow a tag with no attributes.
- Use `sanitize.AnyValue` to allow any value for an attribute (subject to `URIs` checks);
  `Build()` rejects `nil` `AttributeFilter` entries so omitted filters never fail open.
- Use `sanitize.Attributes` as a shorthand for `map[sanitize.AttributeName]sanitize.AttributeFilter`.
- Use `PolicyBuilder.Clone()` to derive variants from a shared builder without mutating it.
- Use `Filter.Add(other)` to merge tag/attribute maps (overwriting colliding attributes
  while preserving sibling attributes and keeping existing attributes when `other` maps
  a tag to `sanitize.NoAttributes`).
- Compose built-in tag groups (`AllowLists`, `AllowImages`, `AllowTables`, `AllowGlobalStandard`)
  and security modifiers (`AddCrossOrigin`, `AddRel`, `AddTarget`,
  `AddIFrameSandbox`, `PrefixIDs`) from `policies`. All modifiers reconcile their
  `Allow`/`Must` rules automatically during `Build()` regardless of call order.

```go
import (
	"fmt"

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

### Streaming and Byte Slices

In addition to `SanitizeString`, `Policy` provides `SanitizeBytes([]byte) []byte` and the
streaming `Sanitize(dst io.Writer, src io.Reader) error`. Always bound untrusted input
sizes before sanitizing:

```go
const maxInputBytes = 1 << 20 // 1 MiB
err := policy.Sanitize(w, io.LimitReader(r.Body, maxInputBytes))
```

Please see the full policy documentation [on pkg.go.dev](https://pkg.go.dev/github.com/empijei/go-html-sanitizer/sanitize#PolicyBuilder).

## Advanced Features

### URI Validation

If `PolicyBuilder.URIs` is `nil`, all URI-bearing attributes (`href`, `src`, `srcset`,
`cite`, `action`, `xlink:href`, etc.) are blocked.

`policies.NewURIs()` (used by `policies.Base()` and `policies.UserGeneratedContent()`)
enables safe defaults:

- **Allowed schemes**: `https` (requires a hostname, forbids userinfo), `mailto` (only on
  external links), and `data` (only valid base64 `image/gif`, `image/jpeg`, `image/png`,
  and `image/webp` on image/`srcset` attributes).
- **`http://` is blocked by default**, along with protocol-relative URLs (`//example.com`),
  whitespace-padded URLs, and non-canonical URLs.
- **Relative URLs** (`/path`, `#anchor`) are allowed by default (`BlockRelative: false`).

Customize schemes, host allowlists, or relative URL handling on the `URIs` struct before
calling `Build()`:

```go
import (
	"net/url"

	"github.com/empijei/go-html-sanitizer/policies"
)

b := policies.Base()
uris := policies.NewURIs()
uris.BlockRelative = true
uris.AllowSchemes["https"] = func(u *url.URL) bool {
	return u.Hostname() == "example.com"
}
// To also permit plain HTTP links, explicitly add "http":
// uris.AllowSchemes["http"] = nil
b.URIs = uris
```

### Attribute Matchers

The [`match`](https://pkg.go.dev/github.com/empijei/go-html-sanitizer/match) package
provides composable, linear-time, non-backtracking string matchers as a safer, faster
alternative to regular expressions for attribute and style filters. Common HTML attribute
matchers (`attr.Dir`, `attr.Lang`, `attr.FreeText`, `attr.ID`, `attr.Rel`,
`attr.TimeISO8601`, `attr.NumberOrPercent`, etc.) live in
[`match/attr`](https://pkg.go.dev/github.com/empijei/go-html-sanitizer/match/attr).

### Style Attribute Sanitization

`PolicyBuilder.Style` tokenizes inline CSS, blocks unsafe constructs (such as `url()`,
`expression()`, `attr()`, `@import`, backslash escapes, and unclosed comments), and lets
you filter declarations by tag, property name, expression, and `!important` without adding
`"style"` to `Allow`:

```go
import (
	"github.com/empijei/go-html-sanitizer/match"
	"github.com/empijei/go-html-sanitizer/policies"
	"github.com/empijei/go-html-sanitizer/sanitize"
)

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

Always validate `style.Expression` in addition to `style.Property` to prevent UI redressing,
clickjacking overlays, or rendering DoS. Please see the full policy documentation
[on pkg.go.dev](https://pkg.go.dev/github.com/empijei/go-html-sanitizer/sanitize#PolicyBuilder).

### Inspection and Error Handling

For security reasons, sanitization failures—including parse errors, `MaxDepth` violations,
and recovered panics inside user-provided modifiers or matchers—fail closed:

- `SanitizeString` returns `""` and `SanitizeBytes` returns `nil`.
- `Sanitize` and `SanitizeInspect` write nothing and return `nil` on sanitization failures;
  they return a non-nil `error` only if `dst` is `nil` or reading from `src` / writing to
  `dst` encounters an I/O error.

To observe sanitization errors in production or trace every keep/drop/unwrap/remove/modify
decision while debugging, pass a `*sanitize.Inspector` to `SanitizeInspect`,
`SanitizeStringInspect`, or `SanitizeBytesInspect` (or use `sanitize.LogInspector(w)` to
stream diagnostic lines directly to an `io.Writer`):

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

1. **DOM-based Parsing**: Uses `golang.org/x/net/html` to parse HTML into a DOM tree, eliminating mutation XSS (mXSS) caused by sanitizer/browser parsing differentials and container breakouts from unbalanced tags.
2. **Strict Allowlisting**: By default, everything is forbidden. You must explicitly allow tags and attributes, and `Build()` rejects `nil` attribute filters so policies never fail open.
3. **URI Validation**: Ensures `href`, `src`, `srcset`, and other URI-bearing attributes use safe schemes and canonical syntax (e.g., blocking `javascript:`, `http:`, protocol-relative URLs, and non-image `data:` URIs by default).
4. **Attribute Normalization**: Removes duplicate attributes, prefixes user-supplied IDs and DOM-clobbering `name`/`usemap`/`headers` attributes (`user-content-`) in `UserGeneratedContent()`, and automatically injects security-hardening attributes such as `rel="nofollow noreferrer ugc"` and `crossorigin="anonymous"`.
5. **Namespace & Rawtext Isolation**: Foreign-content subtrees (`<svg>`, `<math>`) are dropped rather than promoted into the HTML namespace, literal-child rawtext elements strip their children if ever allowed, and `<plaintext>` is never emitted.
6. **Depth Limiting**: DOM traversal is iterative and enforces `PolicyBuilder.MaxDepth` (defaulting to `sanitize.DefaultMaxDepth`) to prevent stack exhaustion from deeply nested inputs.
7. **Continuous Security Fuzzing**: The [`fuzzers`](./fuzzers/doc.go) package includes dedicated fuzz targets covering XSS, mXSS round-trips, grammar-guided HTML, dynamic policy allowlists, URI/`srcset` smuggling, and inline CSS sanitization (`go test ./fuzzers`).

**Embedding Context**: Sanitization always parses inputs as an HTML fragment in a `<body>` context. The sanitized output is only safe to embed directly as HTML children inside a standard `<body>` flow container (such as `<div>` or `<span>`). Do **not** embed sanitized output inside HTML attributes, `<svg>`, `<math>`, `<table>`, `<select>`, `<script>`, `<style>`, `<textarea>`, `<title>`, or `<noscript>` elements.

**Relative URLs & Same-Origin Cookies**: `policies.NewURIs()` allows relative URLs by default (`BlockRelative: false`). Note that `crossorigin="anonymous"` uses Fetch credentials mode `same-origin`, so browsers still send cookies on same-origin requests (e.g. `<img src="/logout">`). Set `BlockRelative = true` (and restrict hosts in `AllowSchemes`) if your application has GET endpoints with side effects on the same origin.

**Input Size Limits**: While `PolicyBuilder.MaxDepth` prevents deep-nesting stack exhaustion, this library does not limit total input size. Always bound the size of untrusted inputs (e.g. with `io.LimitReader` or `http.MaxBytesReader`) before passing them to the sanitizer.

## Comparison

### Features

| Feature                              | bluemonday | go-html-sanitizer |
| :----------------------------------- | :--------: | :---------------: |
| Customizable policies                |     ✅     |        ✅         |
| Strips harmful attributes            |     ✅     |        ✅         |
| Strips harmful tags                  |     ✅     |        ✅         |
| Adds security and privacy attributes |     ✅     |        ✅         |
| Customizable attribute modifiers     |     ❌     |        ✅         |
| Balances tags                        |     ❌     |        ✅         |
| Removes spurious tags                |     ❌     |        ✅         |
| Removes duplicated attributes        |     ❌     |        ✅         |
| Removes invalid HTML tags            |     ❌     |        ✅         |
| Fast, unambiguous matchers           |     ❌     |        ✅         |
| Arbitrary Go code for policies       |     ❌     |        ✅         |
| Style attribute tokenizer            |     ❌     |        ✅         |
| Decision inspection & debug tracing  |     ❌     |        ✅         |

### Performance

**Summary**: While `go-html-sanitizer` offers a safer, more customizable API that performs
better on medium and large inputs, bluemonday is slightly faster and uses slightly less
memory (albeit with more allocations) on very small inputs.

Evaluated on an Apple M4 Pro CPU (`go -C benchmarks test -run=^$ -bench=BenchmarkReal -benchmem ./...`).

| Input  | Size  |
| :----- | ----: |
| Large  | 14 MB |
| Medium | 14 KB |
| Small  |  1 KB |

#### Time per operation

~6% faster overall (slightly slower on small inputs).

| Input   | bluemonday | go-html-sanitizer | Delta   |
| :------ | ---------: | ----------------: | ------: |
| Large   | 215.6 ms   | 190.9 ms          | -11.46% |
| Medium  | 149.9 µs   | 136.3 µs          | -9.07%  |
| Small   | 12.33 µs   | 12.78 µs          | +3.62%  |
| geomean | 735.9 µs   | 692.7 µs          | -5.86%  |

#### Bytes allocated per operation

~38% more memory overall (higher relative cost on small inputs, less impactful on large inputs).

| Input   | bluemonday | go-html-sanitizer | Delta   |
| :------ | ---------: | ----------------: | ------: |
| Large   | 145.8 MiB  | 166.3 MiB         | +14.03% |
| Medium  | 120.5 KiB  | 145.0 KiB         | +20.37% |
| Small   | 9.516 KiB  | 18.17 KiB         | +90.92% |
| geomean | 555.3 KiB  | 765.5 KiB         | +37.87% |

#### Allocations per operation

~55% fewer allocations (always allocates fewer times).

| Input   | bluemonday | go-html-sanitizer | Delta   |
| :------ | ---------: | ----------------: | ------: |
| Large   | 5.067M     | 1.901M            | -62.48% |
| Medium  | 3.370k     | 1.382k            | -58.99% |
| Small   | 304.0      | 176.0             | -42.11% |
| geomean | 17.32k     | 7.733k            | -55.34% |

## Playground

This module comes with a playground (`go -C playground run .`) that allows you to
experiment with your policy to see how it works, inspect keep/drop decisions, and compare
results with tokenizer-based sanitizers like bluemonday.

![Screenshot of the playground showing a simple HTML payload](./playground/playground.png)
