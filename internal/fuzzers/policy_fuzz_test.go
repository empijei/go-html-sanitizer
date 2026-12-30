package fuzzers

import (
	"net/url"
	"testing"

	"github.com/empijei/go-html-sanitizer/match"
	"github.com/empijei/go-html-sanitizer/match/attr"
	"github.com/empijei/go-html-sanitizer/internal/uriattrs"
	"github.com/empijei/go-html-sanitizer/policies"
	"github.com/empijei/go-html-sanitizer/sanitize"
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
// (testing Allow, Must, AllTags, Remove, URIs, and attribute modifiers) AND
// adversarial HTML simultaneously.
//
// It guarantees that:
//   - No tag outside the policy's effective allowlist ever survives.
//   - Tags present only in Policy.Must (not in Policy.Allow) never survive.
//   - No tag in Policy.Remove ever survives.
//   - No script tags, event handlers, or dangerous URIs ever survive.
//   - Policy.Must attributes are always enforced on allowed tags.
//   - AddIFrameSandbox cannot be bypassed when iframes are allowed.
func FuzzDynamicPolicyAllowlist(f *testing.F) {
	f.Add(uint64(0x00ff00ff), uint64(0x12345678), uint8(0), `<a href="javascript:alert(1)" onclick="alert(1)">x</a><script>alert(1)</script>`)
	f.Add(uint64(0xffffffff), uint64(0x0000ffff), uint8(3), `<iframe src="https://example.com" sandbox="allow-scripts" onload="alert(1)"></iframe>`)
	f.Add(uint64(0x0f0f0f0f), uint64(0xf0f0f0f0), uint8(7), `<img src="data:image/svg+xml,<svg onload=alert(1)>" onerror="alert(1)">`)
	f.Add(uint64(0x00800001), uint64(0x00000001), uint8(15), `<iframe src="https://example.com" sandbox="allow-scripts" sandbox="allow-same-origin"></iframe>`)
	f.Add(uint64(0x55555555), uint64(0xaaaaaaaa), uint8(31), `<svg><style><img src=x onerror=alert(1)></style></svg><div onclick=alert(1)>ok</div>`)

	f.Fuzz(func(t *testing.T, tagBits uint64, attrBits uint64, flags uint8, htmlIn string) {
		b, opts := buildDynamicPolicy(tagBits, attrBits, flags)
		p, err := b.Build()
		if err != nil {
			t.Fatalf("failed to build dynamic policy: %v", err)
		}

		out := sanitizeChecked(t, p, htmlIn)
		verifySanitized(t, b, htmlIn, out, opts)
	})
}

func buildDynamicPolicy(tagBits uint64, attrBits uint64, flags uint8) (*sanitize.PolicyBuilder, oracleOptions) {
	b := &sanitize.PolicyBuilder{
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
		b.URIs = u
	}

	for i, tag := range dynamicPolicyTagPool {
		if (tagBits>>uint(i))&1 == 0 {
			continue
		}
		amap := sanitize.Attributes{}
		for j, aName := range dynamicPolicySafeAttrPool {
			if (attrBits>>uint((i+j)%32))&1 == 0 {
				continue
			}
			// Only allow URI-bearing attributes on tags where they are valid URI attributes.
			if _, isURI := uriattrs.Lookup(tag, aName); uriBearingAttrs[aName] && !isURI {
				continue
			}
			amap[aName] = safeFilterForAttr(aName)
		}
		b.Allow[tag] = amap
	}

	if enableGlobalAttrs {
		b.Allow[sanitize.AllTags] = sanitize.Attributes{
			"dir":   attr.Dir,
			"lang":  attr.Lang,
			"id":    attr.ID,
			"title": attr.FreeText,
		}
	}

	if enableMust {
		// Always populate Must for "a" and "img" even if absent from Allow,
		// verifying that Must acts strictly as a constraint and never
		// implicitly allows tags.
		b.Must["a"] = sanitize.Attributes{"href": sanitize.AnyValue}
		b.Must["img"] = sanitize.Attributes{"src": sanitize.AnyValue}
	}

	if enableRemoveExtra {
		// Remove overrides Allow even if tag is in Allow/Must.
		b.Remove["blockquote"] = " "
		b.Remove["table"] = ""
	}

	opts := oracleOptions{
		allowRelative: !blockRelative,
		checkNoURIs:   nilURIs,
	}

	if enableModifiers {
		policies.AddCrossOrigin(b)
		policies.AddRel(b)
		policies.AddTarget(b)
		if allowIframe, ok := b.Allow["iframe"]; ok {
			// Ensure sandbox attribute is allowed so the modifier's value survives filtering.
			allowIframe["sandbox"] = sanitize.AnyValue
			policies.AddIFrameSandbox(b, policies.SandboxAllowForms)
			sbx := string(policies.SandboxAllowForms)
			opts.expectedIframeSandbox = &sbx
		}
	}

	return b, opts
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
		return sanitize.AnyValue
	}
}
