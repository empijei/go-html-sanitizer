# Features

- [ ] Rewrite `src` (like `bluemonday.Policy.RewriteSrc`)

# Decisions & Open Questions

- [ ] Map of tags to replace with space (could provide a simple default based on HTML flow content, improving on `bluemonday.Policy.AddSpaceWhenStrippingTag`)
- [ ] Evaluate `AllowElementsContent`-style use cases
- [ ] Evaluate helper for `data-*` attributes
- [ ] Check whether additional measures are needed for prototype pollution / DOM clobbering (beyond `policies.PrefixIDs`)
