# Features

- [ ] Rewrite Rules
  - [ ] Rewrite `src` (like `bluemonday.Policy.RewriteSrc`)
  - [x] Add `target="_blank"` to fully qualified links (`policies.AddAttributeTarget`)
  - [x] Add `rel="nofollow noreferrer ugc"` to links (`policies.AddAttributeRel`)
  - [x] Add `sandbox` attribute to iframes if allowed (`policies.AddIFrameSandbox`)
  - [x] Add `crossorigin="anonymous"` (`policies.AddAttributeCrossOrigin`)
- [x] Allow data URI images (`policies.NewURIs`)
- [x] Global attribute rules (`sanitize.AllTags`)
- [x] Debug/inspection probe to explain why nodes/attributes are kept or removed (`sanitize.Inspector`, `sanitize.Trace`, `Policy.SanitizeInspect`)
- [x] Tokenize CSS to allow `style` attribute allowlisting (`PolicyBuilder.Style`, `sanitize.StyleFilter`)

# Prebuilt policies

- [x] Allow Lists (`policies.AllowLists`)
- [x] Allow Images (`policies.AllowImages`)
- [x] Allow Tables (`policies.AllowTables`)
- [x] Allow Data URI images (`policies.NewURIs`)
- [x] Validate URLs with optional relative blocking (`policies.URIs.BlockRelative`)
- [x] User-generated content policy (`policies.UserGeneratedContent`)

# Decisions & Open Questions

- [ ] Map of tags to replace with space (could provide a simple default based on HTML flow content, improving on `bluemonday.Policy.AddSpaceWhenStrippingTag`)
- [x] No: Should we allow comments?
- [ ] Evaluate `AllowElementsContent`-style use cases
- [x] No: Do we want special rules like `AllowMatching`? (Users can pass any `AttributeFilter` function directly)
- [ ] Evaluate helper for `data-*` attributes
- [ ] Check whether additional measures are needed for prototype pollution / DOM clobbering (beyond `policies.PrefixIDs`)
- [x] No `AllowUnsafe` helper
- [x] `Sanitize` signature: `Sanitize(dst io.Writer, src io.Reader) error`

# Checks

Verify how programmatically constructed or non-canonical trees behave on render/re-parse (covered in `fuzzers/mxss_fuzz_test.go`).
