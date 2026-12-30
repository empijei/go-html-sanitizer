# Go HTML Sanitizer

[![Go Reference](https://pkg.go.dev/badge/github.com/empijei/go-html-sanitizer.svg)](https://pkg.go.dev/github.com/empijei/go-html-sanitizer)
[![Go Version](https://empijei.github.io/go-html-sanitizer/badges/go-version.svg)](https://github.com/empijei/go-html-sanitizer/blob/main/go.mod)
[![CI](https://github.com/empijei/go-html-sanitizer/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/empijei/go-html-sanitizer/actions/workflows/ci.yml)
[![Lint](https://github.com/empijei/go-html-sanitizer/actions/workflows/lint.yml/badge.svg?branch=main)](https://github.com/empijei/go-html-sanitizer/actions/workflows/lint.yml)
[![Coverage](https://empijei.github.io/go-html-sanitizer/badges/coverage.svg)](https://empijei.github.io/go-html-sanitizer/badges/coverage.html)
[![License](https://empijei.github.io/go-html-sanitizer/badges/license.svg)](https://github.com/empijei/go-html-sanitizer/blob/main/LICENSE)

A DOM-based HTML sanitizer for Go. Parse untrusted HTML into a DOM tree, apply an
allowlist policy, and render balanced, canonical markup safe to embed in a `<body>`
container.

**[Try the live Playground](https://empijei.github.io/go-html-sanitizer/)**

## Why DOM-Based?

Token-based sanitizers scan flat streams of tags, so unbalanced input can break out of
surrounding markup. For example, in `<div class="user-content">{{.UserContent}}</div>`,
an input of `</div>_injection_` produces:

- **Token-based:** `<div class="user-content"></div>_injection_</div>`
- **DOM-based:** `<div class="user-content">_injection_</div>`

## Packages

| Package | Description |
| :------ | :---------- |
| [`sanitize`](https://pkg.go.dev/github.com/empijei/go-html-sanitizer/sanitize) | `PolicyBuilder`, compiled `Policy`, inline CSS `StyleFilter`, and `Inspector`/`Trace` APIs. |
| [`policies`](https://pkg.go.dev/github.com/empijei/go-html-sanitizer/policies) | Prebuilt builders (`UserGeneratedContent`, `Base`, `Strict`), tag groups, `URIs`, and security modifiers. |
| [`match`](https://pkg.go.dev/github.com/empijei/go-html-sanitizer/match) | Linear-time, non-backtracking (ReDoS-proof) string matchers. |
| [`match/attr`](https://pkg.go.dev/github.com/empijei/go-html-sanitizer/match/attr) | Prebuilt matchers for common HTML attributes (`Dir`, `Lang`, `ID`, `Rel`, `TimeISO8601`, etc.). |

## Installation

```bash
go get github.com/empijei/go-html-sanitizer
```

## Usage

Compile a `*sanitize.Policy` once at startup—compiled policies are immutable and safe
for concurrent use.

### Quickstart

```go
import "github.com/empijei/go-html-sanitizer/policies"

var ugcp = policies.UserGeneratedContent().MustBuild()

func Sanitize(untrusted string) string {
	return ugcp.SanitizeString(untrusted)
}
```

| Behavior | Input | Output |
| :--- | :--- | :--- |
| Drops event handlers, adds `crossorigin` | `<img src=x onerror=alert(1)>` | `<img src="x" crossorigin="anonymous"/>` |
| Balances tags | `<u>a <i>b</u> c</i>` | `<u>a <i>b</i></u><i> c</i>` |
| Drops orphaned closing tags | `</div> text` | ` text` |
| Strips duplicate attributes | `<a href="a" href="b">x</a>` | `<a href="a" rel="nofollow noreferrer ugc">x</a>` |
| Hardens external links | `<a href="https://example.com">x</a>` | `<a href="https://example.com" rel="nofollow noreferrer ugc" target="_blank">x</a>` |

`&sanitize.Policy{}` (or `policies.Strict()`) unwraps all tags to escaped text.
`policies.Base()` additionally sets `Remove: policies.DefaultRemove()`, discarding
dangerous or non-visual subtrees (`<script>`, `<style>`, `<template>`, `<svg>`, `<math>`, etc.).

### Custom Policies

Start from `policies.Base()`, configure `Allow`, `Must`, `Remove`, `URIs`, `Style`, and
`ModifyAttributes`, then call `Build()`.

- Use `sanitize.NoAttributes` for attribute-free tags and `sanitize.AnyValue` to permit
  any value (`Build()` rejects `nil` filters).
- Call `policies.AddRel` and `policies.AddTarget` after configuring `Allow` for link tags.
- `PolicyBuilder.Style` screens unsafe CSS (`url()`, `expression()`, `attr()`, `@import`,
  comments, escapes) without listing `"style"` in `Allow`. Listing `"style"` in `Allow`
  or `Must` when `Style` is `nil` fails `Build()`.
- `PolicyBuilder.Clone()` derives independent builder variants.

```go
b := policies.Base()
b.Allow["b"] = sanitize.NoAttributes
b.Allow["a"] = sanitize.Attributes{"rel": sanitize.AnyValue}
b.Must["a"] = sanitize.Attributes{"href": sanitize.AnyValue}
b.ModifyAttributes["a"] = []sanitize.AttributeModifier{
	func(_ string, attrs *[]html.Attribute) {
		sanitize.SetAttribute(attrs, "rel", "nofollow")
	},
}

// Optional: customize URIs (default allows https, mailto, base64 image data:, and relative URLs).
uris := policies.NewURIs()
uris.BlockRelative = true
uris.AllowSchemes["https"] = func(u *url.URL) bool { return u.Hostname() == "example.com" }
b.URIs = uris

// Optional: allow safe inline CSS declarations.
b.Style = func(_ sanitize.TagName, tok sanitize.StyleToken) bool {
	return !tok.Important && tok.Property == "color" && tok.Expression == "red"
}

policy, err := b.Build()
```

### Streaming and Inspection

Bound untrusted input sizes before sanitizing:

```go
err := policy.Sanitize(w, io.LimitReader(r.Body, 1<<20))
```

Sanitization errors (parse failures, `MaxDepth` exceeded, recovered panics) fail closed:
`SanitizeString` returns `""`, `SanitizeBytes` returns `nil`, and `Sanitize` writes
nothing and returns `nil` (returning non-nil only for `nil` `dst` or I/O errors). Use
`SanitizeInspect` / `SanitizeStringInspect` / `SanitizeBytesInspect` with `*sanitize.Inspector`
or `sanitize.Trace` to observe errors and per-node decisions.

See [pkg.go.dev](https://pkg.go.dev/github.com/empijei/go-html-sanitizer) for full API documentation.

## Security Boundaries

- **Embedding context:** Output is parsed in a `<body>` context and is only safe as HTML
  children inside a standard `<body>` flow container (e.g. `<div>`, `<span>`)—not inside
  attributes, rawtext elements (`<script>`, `<style>`, `<textarea>`, `<title>`, `<noscript>`),
  or foreign namespaces (`<svg>`, `<math>`).
- **Input size limits:** `PolicyBuilder.MaxDepth` bounds nesting depth, not total byte
  length. Limit untrusted input size before calling the sanitizer.
- **Relative URLs & cookies:** `policies.NewURIs()` allows relative URLs by default.
  Set `BlockRelative = true` (and restrict hosts in `AllowSchemes`) if your app has
  same-origin `GET` endpoints with side effects.
- **Inline styles:** Always validate `StyleToken.Expression` (not just `Property`) to
  prevent UI redressing or rendering DoS.
- **Fuzzing:** Security fuzz targets live in `internal/fuzzers` (`go test ./internal/fuzzers`).

## Comparison

| Feature | bluemonday | go-html-sanitizer |
| :--- | :---: | :---: |
| Customizable policies & security attributes | ✅ | ✅ |
| Balances tags & removes spurious/invalid tags | ❌ | ✅ |
| Strips duplicate attributes | ❌ | ✅ |
| Custom attribute modifiers | ❌ | ✅ |
| Linear-time matchers & arbitrary Go filters | ❌ | ✅ |
| Inline `style` attribute tokenizer | ❌ | ✅ |
| Decision inspection & debug tracing | ❌ | ✅ |

Run benchmarks against `bluemonday` locally:

```bash
go -C benchmarks test -run=^$ -bench=BenchmarkReal -benchmem ./...
```

## Playground

Try policies interactively and compare output side-by-side with `bluemonday` in the
**[online WASM playground](https://empijei.github.io/go-html-sanitizer/)**, or run it
locally with `go -C playground run .`.

![Screenshot of the playground showing a simple HTML payload](./playground/playground.png)
