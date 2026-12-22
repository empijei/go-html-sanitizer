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

// ensureAttrAllowed ensures that if tag is already enabled in p.Allow (or p.Must),
// the attribute is allowed so that filterAttributes will not silently strip an
// attribute injected by a security-enforcing modifier.
func ensureAttrAllowed(p *sanitize.Policy, tag sanitize.TagName, attrName sanitize.AttributeName, flt sanitize.AttributeFilter) {
	if p == nil {
		return
	}
	_, inAllow := p.Allow[tag]
	_, inMust := p.Must[tag]
	if !inAllow && !inMust {
		return
	}
	if _, ok := p.Allow[tag][attrName]; ok {
		return
	}
	if _, ok := p.Must[tag][attrName]; ok {
		return
	}
	if _, ok := p.Allow[sanitize.AllTags][attrName]; ok {
		return
	}
	if p.Allow == nil {
		p.Allow = sanitize.Filter{}
	}
	if p.Allow[tag] == nil {
		p.Allow[tag] = map[sanitize.AttributeName]sanitize.AttributeFilter{}
	}
	p.Allow[tag][attrName] = flt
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
// If "iframe" is already allowed in p.Allow (or p.Must) without an explicit
// "sandbox" attribute rule, this helper also allows "sandbox" matching the
// configured allowlist so the attribute is not silently stripped during filtering.
//
// Security warning: never combine [SandboxAllowScripts] and [SandboxAllowSameOrigin]
// on untrusted or same-origin iframes, as the framed document can remove its own
// sandbox attribute and escape sandboxing.
func AddIFrameSandbox(p *sanitize.Policy, allow ...SandboxValue) {
	var sb strings.Builder
	for i, v := range allow {
		if i > 0 {
			sb.WriteRune(' ')
		}
		sb.WriteString(string(v))
	}
	sbx := sb.String()

	applySandbox := func(_ string, attrs *[]html.Attribute) {
		var sandbox *html.Attribute
	loop:
		for i, attr := range *attrs {
			if attr.Namespace != "" {
				continue
			}
			switch attr.Key {
			case "sandbox":
				sandbox = &(*attrs)[i]
				break loop
			}
		}
		if sandbox != nil {
			sandbox.Val = sbx
			return
		}
		(*attrs) = append((*attrs), html.Attribute{Key: "sandbox", Val: sbx})
	}
	if p.ModifyAttributes == nil {
		p.ModifyAttributes = map[sanitize.TagName][]sanitize.AttributeModifier{}
	}
	p.ModifyAttributes["iframe"] = append(p.ModifyAttributes["iframe"], applySandbox)
	ensureAttrAllowed(p, "iframe", "sandbox", match.Exact(sbx).Matcher())
}

// AddAttributeCrossOrigin adds the crossorigin=anonymous attribute to tags that support it.
func AddAttributeCrossOrigin(p *sanitize.Policy) {
	add := func(_ string, attrs *[]html.Attribute) {
		var crossOrigin *html.Attribute
	loop:
		for i, attr := range *attrs {
			if attr.Namespace != "" {
				continue
			}
			switch attr.Key {
			case "crossorigin":
				crossOrigin = &(*attrs)[i]
				break loop
			}
		}
		if crossOrigin == nil {
			(*attrs) = append((*attrs), html.Attribute{Key: "crossorigin", Val: "anonymous"})
			return
		}
		crossOrigin.Val = "anonymous"
	}
	addCrossOriginMap := map[sanitize.TagName][]sanitize.AttributeModifier{
		"audio": {add}, "img": {add}, "link": {add}, "script": {add}, "video": {add},
	}
	p.ModifyAttributes.Add(addCrossOriginMap)
	for tag := range addCrossOriginMap {
		ensureAttrAllowed(p, tag, "crossorigin", anon)
	}
}

// AddAttributeTarget adds the target=_blank attribute to tags that support it.
func AddAttributeTarget(p *sanitize.Policy) {
	add := func(_ string, attrs *[]html.Attribute) {
		var href, target *html.Attribute
		for i, attr := range *attrs {
			if attr.Namespace != "" {
				continue
			}
			switch attr.Key {
			case "target":
				if target == nil {
					target = &(*attrs)[i]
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
		u, err := url.Parse(strings.TrimSpace(href.Val))
		if err != nil {
			return
		}
		if !u.IsAbs() && u.Host == "" {
			return
		}
		if target == nil {
			(*attrs) = append((*attrs), html.Attribute{Key: "target", Val: "_blank"})
			return
		}
		target.Val = "_blank"
	}
	addTargetMap := map[sanitize.TagName][]sanitize.AttributeModifier{
		"a": {add}, "area": {add}, "link": {add},
	}
	p.ModifyAttributes.Add(addTargetMap)
	for tag := range addTargetMap {
		ensureAttrAllowed(p, tag, "target", blank)
	}
}

var defaultRels = []string{"nofollow", "noreferrer", "ugc"}

// AddAttributeRel adds the rel attribute to tags that support it.
// Passing no arguments adds a safe set of defaults.
func AddAttributeRel(p *sanitize.Policy, vals ...string) {
	if len(vals) == 0 {
		vals = defaultRels
	}
	reqVals := make([]string, 0, len(vals))
	reqSet := make(map[string]struct{}, len(vals))
	for _, v := range vals {
		low := strings.ToLower(v)
		if _, dup := reqSet[low]; dup {
			continue
		}
		reqSet[low] = struct{}{}
		reqVals = append(reqVals, v)
	}
	prebuilt := strings.Join(reqVals, " ")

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
		if rel == nil {
			(*attrs) = append((*attrs), html.Attribute{
				Key: "rel",
				Val: prebuilt,
			})
			return
		}
		if rel.Val == "" {
			rel.Val = prebuilt
			return
		}

		// Filter user-supplied rel tokens against the policy's rel filter (if any)
		// before appending required defaults, so invalid tokens or whitespace
		// cannot cause filterAttributes to drop the entire rel attribute.
		relFilter := relAttrFilter(p, tag)

		seen, release := relAddPool.Get()
		defer release()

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
		rel.Val = rebuilt
	}
	addRelMap := map[sanitize.TagName][]sanitize.AttributeModifier{
		"a": {add}, "area": {add}, "base": {add}, "link": {add},
	}
	p.ModifyAttributes.Add(addRelMap)
	relFlt := attr.Rel
	if !relFlt(prebuilt) {
		relFlt = match.Exact(prebuilt).Matcher()
	}
	for tag := range addRelMap {
		ensureAttrAllowed(p, tag, "rel", relFlt)
	}
}

func relAttrFilter(p *sanitize.Policy, tag sanitize.TagName) sanitize.AttributeFilter {
	if flt, ok := p.Allow[tag]["rel"]; ok {
		return flt
	}
	if flt, ok := p.Must[tag]["rel"]; ok {
		return flt
	}
	if flt, ok := p.Allow[sanitize.AllTags]["rel"]; ok {
		return flt
	}
	return nil
}

var relAddPool = mpool.New[string, struct{}]()

// DefaultIDPrefix is the default prefix used by [PrefixIDs] to isolate
// user-supplied element IDs and prevent DOM clobbering.
const DefaultIDPrefix = "user-content-"

// PrefixIDs adds a prefix to user-supplied id attributes (as well as
// corresponding map.name, img/input/object usemap, and td/th headers references)
// to prevent DOM clobbering of window/document properties and host page IDs.
//
// Passing an empty prefix uses [DefaultIDPrefix]. The transformation is
// idempotent: values that already start with the prefix are not double-prefixed.
func PrefixIDs(p *sanitize.Policy, prefix string) {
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

	prefixMapName := func(_ string, attrs *[]html.Attribute) {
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

	p.ModifyAttributes.Add(sanitize.Modifier{
		sanitize.AllTags: {prefixID},
		"map":            {prefixMapName},
		"img":            {prefixUseMap},
		"input":          {prefixUseMap},
		"object":         {prefixUseMap},
		"td":             {prefixHeaders},
		"th":             {prefixHeaders},
	})
}
