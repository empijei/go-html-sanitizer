package policies

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/empijei/go-html-sanitizer/internal/mpool"
	"github.com/empijei/go-html-sanitizer/match"
	"github.com/empijei/go-html-sanitizer/match/attr"
	"github.com/empijei/go-html-sanitizer/sanitize"
	"golang.org/x/net/html"
)

// ensureAttrAllowed ensures that if tag is already enabled in b.Allow,
// the attribute is allowed and accepts requiredVal so filterAttributes will not
// silently strip an attribute injected by a security-enforcing modifier.
func ensureAttrAllowed(b *sanitize.PolicyBuilder, tag sanitize.TagName, attrName sanitize.AttributeName, flt sanitize.AttributeFilter, requiredVal string) {
	if b == nil {
		return
	}
	allowMap, inAllow := b.Allow[tag]
	if !inAllow {
		return
	}
	if match, ok := allowMap[attrName]; ok {
		if match == nil {
			allowMap[attrName] = flt
			return
		}
		if match(requiredVal) {
			return
		}
		allowMap[attrName] = func(v string) bool {
			return match(v) || flt(v)
		}
		return
	}
	if match, ok := b.Must[tag][attrName]; ok {
		if match == nil {
			b.Must[tag][attrName] = flt
			return
		}
		if match(requiredVal) {
			return
		}
		b.Must[tag][attrName] = func(v string) bool {
			return match(v) || flt(v)
		}
		return
	}
	if match, ok := b.Allow[sanitize.AllTags][attrName]; ok {
		if match != nil && match(requiredVal) {
			return
		}
	}
	if allowMap == nil {
		allowMap = sanitize.Attributes{}
		b.Allow[tag] = allowMap
	}
	allowMap[attrName] = flt
}

// setMustAttr sets a mandatory attribute constraint on b.Must[tag][attrName]
// (which does not implicitly allow tag) and reconciles any existing rule on
// b.Allow[tag][attrName] so the enforced value is not stripped.
func setMustAttr(b *sanitize.PolicyBuilder, tag sanitize.TagName, attrName sanitize.AttributeName, flt sanitize.AttributeFilter) {
	if b.Must == nil {
		b.Must = sanitize.Filter{}
	}
	if b.Must[tag] == nil {
		b.Must[tag] = sanitize.Attributes{}
	}
	b.Must[tag][attrName] = flt
	if allowMap, ok := b.Allow[tag]; ok && allowMap != nil {
		if _, hasAttr := allowMap[attrName]; hasAttr {
			allowMap[attrName] = flt
		}
	}
}

// SandboxValue is a value for the iframe.sandbox attribute.
type SandboxValue string

const (
	// SandboxAllowDownloads is the value for Allow Downloads.
	SandboxAllowDownloads SandboxValue = "allow-downloads"
	// SandboxAllowDownloadsWithoutUserActivation is the value for Allow Downloads Without User Activation.
	SandboxAllowDownloadsWithoutUserActivation SandboxValue = "allow-downloads-without-user-activation"
	// SandboxAllowForms is the value for Allow Forms.
	SandboxAllowForms SandboxValue = "allow-forms"
	// SandboxAllowModals is the value for Allow Modals.
	SandboxAllowModals SandboxValue = "allow-modals"
	// SandboxAllowOrientationLock is the value for Allow Orientation Lock.
	SandboxAllowOrientationLock SandboxValue = "allow-orientation-lock"
	// SandboxAllowPointerLock is the value for Allow Pointer Lock.
	SandboxAllowPointerLock SandboxValue = "allow-pointer-lock"
	// SandboxAllowPopups is the value for Allow Popups.
	SandboxAllowPopups SandboxValue = "allow-popups"
	// SandboxAllowPopupsToEscapeSandbox is the value for Allow Popups To Escape Sandbox.
	SandboxAllowPopupsToEscapeSandbox SandboxValue = "allow-popups-to-escape-sandbox"
	// SandboxAllowPresentation is the value for Allow Presentation.
	SandboxAllowPresentation SandboxValue = "allow-presentation"
	// SandboxAllowSameOrigin is the value for Allow Same Origin.
	SandboxAllowSameOrigin SandboxValue = "allow-same-origin"
	// SandboxAllowScripts is the value for Allow Scripts.
	SandboxAllowScripts SandboxValue = "allow-scripts"
	// SandboxAllowStorageAccessByUserActivation is the value for Allow Storage Access By User Activation.
	SandboxAllowStorageAccessByUserActivation SandboxValue = "allow-storage-access-by-user-activation"
	// SandboxAllowTopNavigation is the value for Allow Top Navigation.
	SandboxAllowTopNavigation SandboxValue = "allow-top-navigation"
	// SandboxAllowTopNavigationByUserActivation is the value for Allow Top Navigation By User Activation.
	SandboxAllowTopNavigationByUserActivation SandboxValue = "allow-top-navigation-by-user-activation"
)

// AddIFrameSandbox forces the sandbox value on iframes to match the specified allowlist.
//
// It also registers "sandbox" in b.Must["iframe"] (which does not enable iframes
// unless "iframe" is in b.Allow), so iframes fail closed regardless of call order
// and can never survive without the configured sandbox attribute.
//
// Security warning: never combine [SandboxAllowScripts] and [SandboxAllowSameOrigin]
// on untrusted or same-origin iframes, as the framed document can remove its own
// sandbox attribute and escape sandboxing.
func AddIFrameSandbox(b *sanitize.PolicyBuilder, allow ...SandboxValue) {
	if b == nil {
		return
	}
	var sb strings.Builder
	for i, v := range allow {
		if i > 0 {
			sb.WriteRune(' ')
		}
		sb.WriteString(string(v))
	}
	sbx := sb.String()

	applySandbox := func(_ string, attrs *[]html.Attribute) {
		sanitize.SetAttribute(attrs, "sandbox", sbx)
	}
	if b.ModifyAttributes == nil {
		b.ModifyAttributes = sanitize.Modifier{}
	}
	b.ModifyAttributes["iframe"] = append(b.ModifyAttributes["iframe"], applySandbox)
	setMustAttr(b, "iframe", "sandbox", match.Exact(sbx).Matcher())
}

// AddCrossOrigin adds the crossorigin=anonymous attribute to tags that support it.
//
// It also registers "crossorigin" in b.Must for those tags (without enabling the
// tags themselves), so enabled media/resource tags fail closed regardless of call order.
func AddCrossOrigin(b *sanitize.PolicyBuilder) {
	if b == nil {
		return
	}
	add := func(_ string, attrs *[]html.Attribute) {
		sanitize.SetAttribute(attrs, "crossorigin", "anonymous")
	}
	addCrossOriginMap := sanitize.Modifier{
		"audio": {add}, "img": {add}, "link": {add}, "script": {add}, "video": {add},
	}
	b.ModifyAttributes.Add(addCrossOriginMap)
	for tag := range addCrossOriginMap {
		setMustAttr(b, tag, "crossorigin", anon)
	}
}

// hasNetworkHost reports whether raw (after trimming whitespace) parses as a
// URL with a non-empty Host, avoiding url.Parse allocations on common inputs.
func hasNetworkHost(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" {
		return false
	}
	// Fast reject relative fragments and single-slash relative paths.
	if s[0] == '#' || (s[0] == '/' && (len(s) == 1 || s[1] != '/')) {
		return false
	}
	// Fast path for common https:// and http:// URLs without unusual characters.
	if strings.HasPrefix(s, "https://") || strings.HasPrefix(s, "http://") {
		idx := strings.Index(s, "://") + 3
		rest := s[idx:]
		if len(rest) == 0 || rest[0] == '/' || rest[0] == '?' || rest[0] == '#' {
			return false
		}
		simple := true
		for i := 0; i < len(s); i++ {
			b := s[i]
			if b < 0x20 || b == 0x7f || b == '%' {
				simple = false
				break
			}
		}
		if simple {
			return true
		}
	}
	// Fast reject opaque mailto: URLs (no authority host).
	if strings.HasPrefix(s, "mailto:") && !strings.HasPrefix(s, "mailto://") {
		return false
	}
	u, err := url.Parse(s)
	return err == nil && u.Host != ""
}

// AddTarget sets target="_blank" on tags ("a", "area", "link") whose
// href parses as a URL with a network host (replacing any user-supplied target).
// Relative URLs and opaque schemes such as mailto: are left untouched.
//
// Works regardless of whether tags are enabled in b.Allow before or after
// calling AddTarget (without implicitly enabling tags). Deleting "target" from
// b.Allow[tag] on a builder where tag was already enabled when AddTarget was
// called disables target injection for that tag.
func AddTarget(b *sanitize.PolicyBuilder) {
	if b == nil {
		return
	}
	add := func(_ string, attrs *[]html.Attribute) {
		var href *html.Attribute
		for i, a := range *attrs {
			if a.Namespace != "" {
				continue
			}
			if a.Key == "href" {
				href = &(*attrs)[i]
				break
			}
		}
		if href == nil || !hasNetworkHost(href.Val) {
			return
		}
		sanitize.SetAttribute(attrs, "target", "_blank")
	}
	targetTags := []sanitize.TagName{"a", "area", "link"}
	if b.ModifyAttributes == nil {
		b.ModifyAttributes = sanitize.Modifier{}
	}
	wasInAllow := make(map[sanitize.TagName]bool, len(targetTags))
	slots := make(map[sanitize.TagName]int, len(targetTags))
	for _, tag := range targetTags {
		slots[tag] = len(b.ModifyAttributes[tag])
		b.ModifyAttributes[tag] = append(b.ModifyAttributes[tag], nil)
		if _, inAllow := b.Allow[tag]; inAllow {
			wasInAllow[tag] = true
			ensureAttrAllowed(b, tag, "target", blank, "_blank")
		}
	}
	b.OnBuild(func(wb *sanitize.PolicyBuilder) error {
		for _, tag := range targetTags {
			if len(wb.ModifyAttributes[tag]) == 0 {
				continue
			}
			if _, inAllow := wb.Allow[tag]; !inAllow {
				continue
			}
			if wasInAllow[tag] {
				_, inTag := wb.Allow[tag]["target"]
				_, inMust := wb.Must[tag]["target"]
				_, inGlob := wb.Allow[sanitize.AllTags]["target"]
				if !inTag && !inMust && !inGlob {
					continue
				}
			}
			ensureAttrAllowed(wb, tag, "target", blank, "_blank")
			slot := slots[tag]
			if slot >= 0 && slot < len(wb.ModifyAttributes[tag]) && wb.ModifyAttributes[tag][slot] == nil {
				wb.ModifyAttributes[tag][slot] = add
			} else {
				wb.ModifyAttributes[tag] = append(wb.ModifyAttributes[tag], add)
			}
		}
		return nil
	})
}

var defaultRels = []string{"nofollow", "noreferrer", "ugc"}

// parseRelTokens splits vals on whitespace and returns deduplicated tokens
// (preserving first-seen casing) alongside their lowercased lookup set.
func parseRelTokens(vals []string) ([]string, map[string]struct{}) {
	tokens := make([]string, 0, len(vals))
	seen := make(map[string]struct{}, len(vals))
	for _, raw := range vals {
		for tok := range strings.FieldsSeq(raw) {
			low := strings.ToLower(tok)
			if _, dup := seen[low]; dup {
				continue
			}
			seen[low] = struct{}{}
			tokens = append(tokens, tok)
		}
	}
	return tokens, seen
}

// AddRel enforces the given rel tokens on tags ("a", "area", "base",
// "link") that carry an href attribute. Passing no arguments (or only
// whitespace) defaults to "nofollow", "noreferrer", and "ugc".
//
// Effective "rel" filters are evaluated lazily during [sanitize.PolicyBuilder.Build]:
// if a tag has an explicit "rel" filter configured in Allow, Must, or
// Allow[sanitize.AllTags] when Build is called, user-supplied rel tokens
// matching that filter are preserved alongside the required tokens. Otherwise,
// only the exact enforced rel value is allowed and any user-supplied rel
// attribute is overwritten, preventing unexpected widening (such as allowing
// rel="stylesheet" on <link>).
//
// Works regardless of whether tags are enabled in b.Allow before or after
// calling AddRel (without implicitly enabling tags).
func AddRel(b *sanitize.PolicyBuilder, vals ...string) {
	if b == nil {
		return
	}
	reqVals, reqSet := parseRelTokens(vals)
	if len(reqVals) == 0 {
		reqVals, reqSet = parseRelTokens(defaultRels)
	}
	prebuilt := strings.Join(reqVals, " ")
	exactPrebuilt := match.Exact(prebuilt).Matcher()

	relTags := []sanitize.TagName{"a", "area", "base", "link"}

	relTokenFilter := func(base sanitize.AttributeFilter) sanitize.AttributeFilter {
		return func(val string) bool {
			if base != nil && base(val) {
				return true
			}
			count := 0
			for tok := range strings.FieldsSeq(val) {
				count++
				if _, ok := reqSet[strings.ToLower(tok)]; ok {
					continue
				}
				if base == nil || !base(tok) {
					return false
				}
			}
			return count > 0
		}
	}

	reconcileRel := func(target *sanitize.PolicyBuilder, tag sanitize.TagName) {
		allowMap, inAllow := target.Allow[tag]
		if !inAllow {
			return
		}
		hasAllow := false
		if flt, ok := allowMap["rel"]; ok {
			hasAllow = true
			if flt != nil && !flt(prebuilt) {
				allowMap["rel"] = relTokenFilter(flt)
			}
		}
		hasMust := false
		if flt, ok := target.Must[tag]["rel"]; ok {
			hasMust = true
			if flt != nil && !flt(prebuilt) {
				target.Must[tag]["rel"] = relTokenFilter(flt)
			}
		}
		if hasAllow || hasMust {
			return
		}
		if flt, ok := target.Allow[sanitize.AllTags]["rel"]; ok && flt != nil && flt(prebuilt) {
			return
		}
		if allowMap == nil {
			allowMap = sanitize.Attributes{}
			target.Allow[tag] = allowMap
		}
		allowMap["rel"] = exactPrebuilt
	}

	if b.ModifyAttributes == nil {
		b.ModifyAttributes = sanitize.Modifier{}
	}
	slots := make(map[sanitize.TagName]int, len(relTags))
	for _, tag := range relTags {
		slots[tag] = len(b.ModifyAttributes[tag])
		b.ModifyAttributes[tag] = append(b.ModifyAttributes[tag], nil)
	}

	b.OnBuild(func(wb *sanitize.PolicyBuilder) error {
		allowUserRel := make(map[sanitize.TagName]bool, len(relTags))
		tagFilters := make(map[sanitize.TagName]sanitize.AttributeFilter, len(relTags))
		activeTags := make([]sanitize.TagName, 0, len(relTags))

		for _, tag := range relTags {
			if len(wb.ModifyAttributes[tag]) == 0 {
				continue
			}
			if _, inAllow := wb.Allow[tag]; !inAllow {
				continue
			}
			if relAttrFilter(wb, tag) != nil {
				allowUserRel[tag] = true
			}
			reconcileRel(wb, tag)
			if allowUserRel[tag] {
				tagFilters[tag] = relAttrFilter(wb, tag)
			}
			if _, mustHref := wb.Must[tag]["href"]; mustHref {
				if _, hasMustRel := wb.Must[tag]["rel"]; !hasMustRel {
					if flt := relAttrFilter(wb, tag); flt != nil {
						wb.Must[tag]["rel"] = flt
					}
				}
			}
			activeTags = append(activeTags, tag)
		}

		add := func(tag string, attrs *[]html.Attribute) {
			var rel, href *html.Attribute
			for i, a := range *attrs {
				if a.Namespace != "" {
					continue
				}
				switch a.Key {
				case "rel":
					if rel == nil {
						rel = &(*attrs)[i]
					}
				case "href":
					if href == nil {
						href = &(*attrs)[i]
					}
				}
			}
			if href == nil {
				return
			}
			if !allowUserRel[tag] || rel == nil || rel.Val == "" {
				sanitize.SetAttribute(attrs, "rel", prebuilt)
				return
			}

			// Filter user-supplied rel tokens against the tag's rel filter (if any)
			// before appending required defaults, so invalid tokens or whitespace
			// cannot cause filterAttributes to drop the entire rel attribute.
			relFilter := tagFilters[tag]

			seen := relAddPool.Get()
			defer relAddPool.Put(seen)

			var sb strings.Builder
			writeTok := func(tok string) {
				if sb.Len() > 0 {
					sb.WriteByte(' ')
				}
				sb.WriteString(tok)
			}

			for tok := range strings.FieldsSeq(rel.Val) {
				low := strings.ToLower(tok)
				if _, dup := seen[low]; dup {
					continue
				}
				if relFilter != nil && !relFilter(tok) {
					continue
				}
				seen[low] = struct{}{}
				writeTok(tok)
			}
			for _, v := range reqVals {
				if _, present := seen[strings.ToLower(v)]; present {
					continue
				}
				writeTok(v)
			}
			rebuilt := sb.String()
			if relFilter != nil && !relFilter(rebuilt) {
				rebuilt = prebuilt
			}
			sanitize.SetAttribute(attrs, "rel", rebuilt)
		}

		for _, tag := range activeTags {
			slot := slots[tag]
			if slot >= 0 && slot < len(wb.ModifyAttributes[tag]) && wb.ModifyAttributes[tag][slot] == nil {
				wb.ModifyAttributes[tag][slot] = add
			} else {
				wb.ModifyAttributes[tag] = append(wb.ModifyAttributes[tag], add)
			}
		}
		return nil
	})
}

func relAttrFilter(b *sanitize.PolicyBuilder, tag sanitize.TagName) sanitize.AttributeFilter {
	if flt, ok := b.Allow[tag]["rel"]; ok {
		return flt
	}
	if flt, ok := b.Must[tag]["rel"]; ok {
		return flt
	}
	if flt, ok := b.Allow[sanitize.AllTags]["rel"]; ok {
		return flt
	}
	return nil
}

var relAddPool = mpool.New[string, struct{}]()

// DefaultIDPrefix is the default prefix used by [PrefixIDs] to isolate
// user-supplied element IDs and prevent DOM clobbering.
const DefaultIDPrefix = "user-content-"

// PrefixIDs adds a prefix to user-supplied id attributes (as well as
// DOM-clobbering name attributes on map/img/form/iframe/object/embed/a and
// form-associated controls input/button/select/textarea/fieldset/output,
// img/input/object usemap, and td/th headers references) to prevent DOM
// clobbering of window/document/form properties and host page IDs.
//
// Passing an empty prefix uses [DefaultIDPrefix]. The transformation is
// idempotent: values that already start with the prefix are not double-prefixed.
// Prefix is validated during [sanitize.PolicyBuilder.Build] and must match
// both [attr.ID] and [attr.Name].
func PrefixIDs(b *sanitize.PolicyBuilder, prefix string) {
	if b == nil {
		return
	}
	if prefix == "" {
		prefix = DefaultIDPrefix
	}
	b.OnBuild(func(*sanitize.PolicyBuilder) error {
		if !attr.ID(prefix) || !attr.Name(prefix) {
			return fmt.Errorf("policy PrefixIDs: invalid prefix %q (must match attr.ID and attr.Name)", prefix)
		}
		return nil
	})
	prefixVal := func(v string) string {
		if v == "" || strings.HasPrefix(v, prefix) {
			return v
		}
		return prefix + v
	}

	prefixID := func(_ string, attrs *[]html.Attribute) {
		for i := range *attrs {
			a := &(*attrs)[i]
			if a.Namespace != "" || a.Key != "id" {
				continue
			}
			a.Val = prefixVal(a.Val)
			break
		}
	}

	prefixName := func(_ string, attrs *[]html.Attribute) {
		for i := range *attrs {
			a := &(*attrs)[i]
			if a.Namespace != "" || a.Key != "name" {
				continue
			}
			a.Val = prefixVal(a.Val)
			break
		}
	}

	prefixUseMap := func(_ string, attrs *[]html.Attribute) {
		for i := range *attrs {
			a := &(*attrs)[i]
			if a.Namespace != "" || a.Key != "usemap" {
				continue
			}
			if rest, ok := strings.CutPrefix(a.Val, "#"); ok && rest != "" {
				a.Val = "#" + prefixVal(rest)
			}
			break
		}
	}

	prefixHeaders := func(_ string, attrs *[]html.Attribute) {
		for i := range *attrs {
			a := &(*attrs)[i]
			if a.Namespace != "" || a.Key != "headers" {
				continue
			}
			var sb strings.Builder
			for tok := range strings.FieldsSeq(a.Val) {
				if sb.Len() > 0 {
					sb.WriteByte(' ')
				}
				sb.WriteString(prefixVal(tok))
			}
			if sb.Len() > 0 {
				a.Val = sb.String()
			}
			break
		}
	}

	b.ModifyAttributes.Add(sanitize.Modifier{
		sanitize.AllTags: {prefixID},
		"map":            {prefixName},
		"img":            {prefixName, prefixUseMap},
		"form":           {prefixName},
		"iframe":         {prefixName},
		"object":         {prefixName, prefixUseMap},
		"embed":          {prefixName},
		"a":              {prefixName},
		"input":          {prefixName, prefixUseMap},
		"button":         {prefixName},
		"select":         {prefixName},
		"textarea":       {prefixName},
		"fieldset":       {prefixName},
		"output":         {prefixName},
		"td":             {prefixHeaders},
		"th":             {prefixHeaders},
	})
}
