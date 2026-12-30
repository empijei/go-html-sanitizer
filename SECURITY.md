# Security Policy

## Supported Versions

While `go-html-sanitizer` is pre-1.0, security fixes are applied to the `main` branch and released as new minor/patch tags. Consumers should track the latest tagged release.

## Reporting a Vulnerability

Please report suspected security vulnerabilities privately via GitHub Private Vulnerability Reporting:

https://github.com/empijei/go-html-sanitizer/security/advisories/new

Please include a minimal HTML input, the policy configuration used (or note if using `policies.UserGeneratedContent()` / `policies.Base()`), the observed sanitized output, and the expected safe output.

Do not open public issues for security vulnerabilities.

## Scope & Embedding Requirements

When evaluating or integrating `go-html-sanitizer`, note the following documented boundaries:

- **Embedding context**: Inputs are parsed as HTML fragments in a `<body>` context. Sanitized output is only safe to embed as HTML children inside a standard `<body>` flow container (such as `<div>` or `<span>`), not inside HTML attributes, rawtext elements (`<script>`, `<style>`, `<textarea>`, `<title>`, `<noscript>`), or foreign-content elements (`<svg>`, `<math>`).
- **Input size limits**: `PolicyBuilder.MaxDepth` prevents stack exhaustion from deeply nested trees, but the library does not cap total input byte length. Always bound untrusted input sizes (e.g. with `io.LimitReader` or `http.MaxBytesReader`) before calling the sanitizer.
- **Relative URLs & same-origin cookies**: `policies.NewURIs()` allows relative URLs by default (`BlockRelative: false`). Set `BlockRelative = true` (and restrict hosts in `AllowSchemes`) if your application exposes same-origin `GET` endpoints with side effects.
- **Inline styles**: `PolicyBuilder.Style` screens against unsafe CSS constructs (`url()`, `expression()`, `attr()`, comments, backslash escapes, `@`-rules), but callers must still validate `StyleToken.Expression` to prevent UI redressing, clickjacking overlays, or rendering DoS.
