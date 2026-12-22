package fuzzers

import (
	"maps"
	"net/url"
	"strings"
	"testing"

	"github.com/empijei/go-html-sanitizer/match"
	"github.com/empijei/go-html-sanitizer/match/attr"
	"github.com/empijei/go-html-sanitizer/policies"
	"github.com/empijei/go-html-sanitizer/sanitize"
	"golang.org/x/net/html"
)

var dynamicPolicyTagPool = []string{
	"a", "b", "i", "u", "p", "div", "span", "img", "br", "code", "pre",
	"table", "tbody", "tr", "td", "th", "ul", "ol", "li", "blockquote",
	"q", "del", "ins", "iframe", "details", "summary",
}

var dynamicPolicySafeAttrPool = []string{
	"href", "src", "alt", "title", "id", "dir", "lang", "rel", "target",
	"cite", "crossorigin", "sandbox", "width", "height", "colspan", "rowspan",
	"open", "srcset",
}

// FuzzDynamicPolicyAllowlist fuzzes BOTH randomly constructed custom Policies
// (testing Allow, Must, AllTags, Remove, Filter.Relax, Filter.Restrict, URIs,
// and attribute modifiers) AND adversarial HTML simultaneously.
//
// It guarantees that:
//   - No tag outside the policy's effective allowlist ever survives.
//   - No tag in Policy.Remove ever survives.
//   - No script tags, event handlers, or dangerous URIs ever survive.
//   - Policy.Must attributes are always enforced.
//   - AddIFrameSandbox cannot be bypassed when iframes are allowed.
//   - Filter.Restrict never produces elements disallowed by either operand.
func FuzzDynamicPolicyAllowlist(f *testing.F) {
	f.Add(uint64(0x00ff00ff), uint64(0x12345678), uint8(0), `<a href="javascript:alert(1)" onclick="alert(1)">x</a><script>alert(1)</script>`)
	f.Add(uint64(0xffffffff), uint64(0x0000ffff), uint8(3), `<iframe src="https://example.com" sandbox="allow-scripts" onload="alert(1)"></iframe>`)
	f.Add(uint64(0x0f0f0f0f), uint64(0xf0f0f0f0), uint8(7), `<img src="data:image/svg+xml,<svg onload=alert(1)>" onerror="alert(1)">`)
	f.Add(uint64(0x00800001), uint64(0x00000001), uint8(15), `<iframe src="https://example.com" sandbox="allow-scripts" sandbox="allow-same-origin"></iframe>`)
	f.Add(uint64(0x55555555), uint64(0xaaaaaaaa), uint8(31), `<svg><style><img src=x onerror=alert(1)></style></svg><div onclick=alert(1)>ok</div>`)

	f.Fuzz(func(t *testing.T, tagBits uint64, attrBits uint64, flags uint8, htmlIn string) {
		p, opts := buildDynamicPolicy(tagBits, attrBits, flags)

		out := sanitizeChecked(t, p, htmlIn)
		verifySanitized(t, p, htmlIn, out, opts)

		// Also verify Restrict monotonicity: build a second policy with shifted
		// masks, intersect them via Restrict, and assert the intersection never
		// emits a tag that either base policy would reject.
		pB, _ := buildDynamicPolicy(tagBits>>3, attrBits>>2, flags)
		pRestricted := clonePolicyShallow(p)
		pRestricted.Allow.Restrict(pB.Allow)
		// Clear Must on restricted test policy to isolate Allow.Restrict behavior
		// cleanly, while preserving Remove and URIs.
		pRestricted.Must = nil
		restrictedOut := sanitizeChecked(t, pRestricted, htmlIn)

		restrictedOpts := opts
		restrictedOpts.expectedIframeSandbox = nil
		if _, ok := pRestricted.Allow["iframe"]; ok && opts.expectedIframeSandbox != nil {
			restrictedOpts.expectedIframeSandbox = opts.expectedIframeSandbox
		}
		verifySanitized(t, pRestricted, htmlIn, restrictedOut, restrictedOpts)

		specA := compilePolicySpec(p)
		specB := compilePolicySpec(pB)
		nodes, err := html.ParseFragmentWithOptions(
			strings.NewReader(restrictedOut),
			bodyContextNode,
			html.ParseOptionEnableScripting(true),
		)
		if err != nil {
			t.Fatalf("failed to parse restricted output: %v", err)
		}
		for _, root := range nodes {
			for n := range root.Descendants() {
				if n.Type != html.ElementNode {
					continue
				}
				if !specA.isTagAllowed(n.Data) || !specB.isTagAllowed(n.Data) {
					t.Fatalf("Restrict leaked tag <%s> not allowed by both policies!\ninput: %q\nrestricted: %q",
						n.Data, htmlIn, restrictedOut)
				}
			}
		}
	})
}

func buildDynamicPolicy(tagBits uint64, attrBits uint64, flags uint8) (*sanitize.Policy, oracleOptions) {
	p := &sanitize.Policy{
		Allow:            sanitize.Filter{},
		Must:             sanitize.Filter{},
		ModifyAttributes: sanitize.Modifier{},
		Remove:           map[sanitize.TagName]string{"script": "", "style": ""},
	}

	blockRelative := (flags & 1) != 0
	nilURIs := (flags & 2) != 0
	enableGlobalAttrs := (flags & 4) != 0
	enableMust := (flags & 8) != 0
	enableRemoveExtra := (flags & 16) != 0
	enableModifiers := (flags & 32) != 0

	if !nilURIs {
		u := policies.NewURIs()
		u.BlockRelative = blockRelative
		// Optionally test custom scheme validator.
		if (flags & 64) != 0 {
			u.AllowSchemes["https"] = func(parsed *url.URL) bool {
				return parsed.Host != ""
			}
		}
		p.URIs = u
	}

	for i, tag := range dynamicPolicyTagPool {
		if (tagBits>>uint(i))&1 == 0 {
			continue
		}
		amap := map[sanitize.AttributeName]sanitize.AttributeFilter{}
		for j, aName := range dynamicPolicySafeAttrPool {
			if (attrBits>>uint((i+j)%32))&1 == 0 {
				continue
			}
			// Only allow URI-bearing attributes on tags where they are valid URI attributes.
			if uriBearingAttrs[aName] && !tagURIAttributes[tag][aName] {
				continue
			}
			amap[aName] = safeFilterForAttr(aName)
		}
		p.Allow[tag] = amap
	}

	if enableGlobalAttrs {
		p.Allow[sanitize.AllTags] = map[sanitize.AttributeName]sanitize.AttributeFilter{
			"dir":   attr.Dir,
			"lang":  attr.Lang,
			"id":    attr.ID,
			"title": attr.FreeText,
		}
	}

	if enableMust {
		if _, ok := p.Allow["a"]; ok {
			p.Must["a"] = map[sanitize.AttributeName]sanitize.AttributeFilter{"href": nil}
		}
		if _, ok := p.Allow["img"]; ok {
			p.Must["img"] = map[sanitize.AttributeName]sanitize.AttributeFilter{"src": nil}
		}
	}

	if enableRemoveExtra {
		// Remove overrides Allow even if tag is in Allow/Must.
		p.Remove["blockquote"] = " "
		p.Remove["table"] = ""
	}

	opts := oracleOptions{
		allowRelative: !blockRelative,
		checkNoURIs:   nilURIs,
	}

	if enableModifiers {
		policies.AddAttributeCrossOrigin(p)
		policies.AddAttributeRel(p)
		policies.AddAttributeTarget(p)
		if allowIframe, ok := p.Allow["iframe"]; ok {
			// Ensure sandbox attribute is allowed so the modifier's value survives filtering.
			allowIframe["sandbox"] = nil
			policies.AddIFrameSandbox(p, policies.SandboxAllowForms)
			sbx := string(policies.SandboxAllowForms)
			opts.expectedIframeSandbox = &sbx
		}
	}

	// Test Relax composition with a harmless formatting fragment.
	extra := sanitize.Filter{
		"em":     nil,
		"strong": nil,
	}
	if (flags & 128) != 0 {
		p.Allow.Relax(extra)
	}

	return p, opts
}

func safeFilterForAttr(name string) sanitize.AttributeFilter {
	switch name {
	case "dir":
		return attr.Dir
	case "lang":
		return attr.Lang
	case "id":
		return attr.ID
	case "title", "alt":
		return attr.FreeText
	case "rel":
		return attr.Rel
	case "target":
		return match.Exact("_blank").Matcher()
	case "crossorigin":
		return match.Exact("anonymous").Matcher()
	case "width", "height":
		return attr.NumberOrPercent
	case "colspan", "rowspan":
		return match.Integer().Matcher()
	case "open":
		return attr.Open
	default:
		return nil
	}
}

func clonePolicyShallow(p *sanitize.Policy) *sanitize.Policy {
	cp := &sanitize.Policy{
		Allow:            sanitize.Filter{},
		Must:             sanitize.Filter{},
		URIs:             p.URIs,
		ModifyAttributes: sanitize.Modifier{},
		Remove:           maps.Clone(p.Remove),
	}
	for k, v := range p.Allow {
		cp.Allow[k] = maps.Clone(v)
	}
	for k, v := range p.Must {
		cp.Must[k] = maps.Clone(v)
	}
	for k, v := range p.ModifyAttributes {
		cp.ModifyAttributes[k] = append([]sanitize.AttributeModifier(nil), v...)
	}
	return cp
}
