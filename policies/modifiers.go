package policies

import (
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

// AddAttributeCrossOrigin adds the crossorigin=anonymous attribute to tags that support it.
//
// It also registers "crossorigin" in b.Must for those tags (without enabling the
// tags themselves), so enabled media/resource tags fail closed regardless of call order.
func AddAttributeCrossOrigin(b *sanitize.PolicyBuilder) {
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

// AddAttributeTarget sets target="_blank" on tags ("a", "area", "link") whose
// href parses as a URL with a network host (replacing any user-supplied target).
// Relative URLs and opaque schemes such as mailto: are left untouched.
//
// Call AddAttributeTarget after enabling the relevant tags ("a", "area", "link")
// in b.Allow so that "target" is automatically allowed on those tags.
func AddAttributeTarget(b *sanitize.PolicyBuilder) {
	if b == nil {
		return
	}
	add := func(_ string, attrs *[]html.Attribute) {
		var href *html.Attribute
		for i, attr := range *attrs {
			if attr.Namespace != "" {
				continue
			}
			if attr.Key == "href" {
				href = &(*attrs)[i]
				break
			}
		}
		if href == nil || !hasNetworkHost(href.Val) {
			return
		}
		sanitize.SetAttribute(attrs, "target", "_blank")
	}
	addTargetMap := sanitize.Modifier{
		"a": {add}, "area": {add}, "link": {add},
	}
	b.ModifyAttributes.Add(addTargetMap)
	for tag := range addTargetMap {
		ensureAttrAllowed(b, tag, "target", blank, "_blank")
	}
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

// AddAttributeRel enforces the given rel tokens on tags ("a", "area", "base",
// "link") that carry an href attribute. Passing no arguments (or only
// whitespace) defaults to "nofollow", "noreferrer", and "ugc". Existing
// user-supplied rel tokens that pass the tag's rel filter are preserved;
// invalid tokens are stripped.
//
// Call AddAttributeRel after enabling and configuring "rel" filters on the
// relevant tags ("a", "area", "base", "link") in b.Allow: AddAttributeRel
// updates and snapshots those filters so the builder can be cloned and built
// safely without sharing mutable state.
func AddAttributeRel(b *sanitize.PolicyBuilder, vals ...string) {
	if b == nil {
		return
	}
	reqVals, reqSet := parseRelTokens(vals)
	if len(reqVals) == 0 {
		reqVals, reqSet = parseRelTokens(defaultRels)
	}
	prebuilt := strings.Join(reqVals, " ")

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

	relFlt := attr.Rel
	if !relFlt(prebuilt) {
		relFlt = relTokenFilter(attr.Rel)
	}
	for _, tag := range relTags {
		if allowMap, inAllow := b.Allow[tag]; inAllow {
			if match, ok := allowMap["rel"]; ok && match != nil && !match(prebuilt) {
				allowMap["rel"] = relTokenFilter(match)
				continue
			}
		}
		ensureAttrAllowed(b, tag, "rel", relFlt, prebuilt)
	}

	// Snapshot the effective rel filter per tag so the modifier never reads
	// mutable PolicyBuilder maps during sanitization.
	tagFilters := make(map[sanitize.TagName]sanitize.AttributeFilter, len(relTags))
	for _, tag := range relTags {
		tagFilters[tag] = relAttrFilter(b, tag)
	}

	add := func(tag string, attrs *[]html.Attribute) {
		var rel, href *html.Attribute
		for i, attr := range *attrs {
			if attr.Namespace != "" {
				continue
			}
			switch attr.Key {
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
		if rel == nil || rel.Val == "" {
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

	addRelMap := make(sanitize.Modifier, len(relTags))
	for _, tag := range relTags {
		addRelMap[tag] = []sanitize.AttributeModifier{add}
	}
	b.ModifyAttributes.Add(addRelMap)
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
// DOM-clobbering name attributes on map/img/form/iframe/object/embed/a,
// img/input/object usemap, and td/th headers references) to prevent DOM
// clobbering of window/document properties and host page IDs.
//
// Passing an empty prefix uses [DefaultIDPrefix]. The transformation is
// idempotent: values that already start with the prefix are not double-prefixed.
func PrefixIDs(b *sanitize.PolicyBuilder, prefix string) {
	if b == nil {
		return
	}
	if prefix == "" {
		prefix = DefaultIDPrefix
	}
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
		"input":          {prefixUseMap},
		"td":             {prefixHeaders},
		"th":             {prefixHeaders},
	})
}
