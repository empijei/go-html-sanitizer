package fuzzers

import (
	"fmt"
	"strings"
	"testing"

	"github.com/empijei/go-html-sanitizer/match"
	"github.com/empijei/go-html-sanitizer/policies"
	"github.com/empijei/go-html-sanitizer/sanitize"
)

type uriTarget struct {
	tag  string
	attr string
}

// allURITargets covers every tag/attribute pair governed by sanitize/uris.go and policies/urls.go.
var allURITargets = []uriTarget{
	{"a", "href"},
	{"a", "ping"},
	{"area", "href"},
	{"area", "ping"},
	{"audio", "src"},
	{"base", "href"},
	{"blockquote", "cite"},
	{"button", "formaction"},
	{"del", "cite"},
	{"embed", "src"},
	{"form", "action"},
	{"iframe", "src"},
	{"iframe", "longdesc"},
	{"img", "src"},
	{"img", "srcset"},
	{"img", "longdesc"},
	{"img", "usemap"},
	{"input", "src"},
	{"input", "formaction"},
	{"input", "usemap"},
	{"ins", "cite"},
	{"link", "href"},
	{"link", "imagesrcset"},
	{"object", "data"},
	{"object", "codebase"},
	{"object", "archive"},
	{"object", "classid"},
	{"object", "usemap"},
	{"q", "cite"},
	{"source", "src"},
	{"source", "srcset"},
	{"track", "src"},
	{"video", "src"},
	{"video", "poster"},
	{"table", "background"},
	{"td", "background"},
	{"th", "background"},
	{"tr", "background"},
	{"thead", "background"},
	{"tbody", "background"},
	{"tfoot", "background"},
}

func makeAllURIsPolicy(uris sanitize.URIs) (*sanitize.PolicyBuilder, *sanitize.Policy) {
	allow := sanitize.Filter{}
	for _, ut := range allURITargets {
		if allow[ut.tag] == nil {
			allow[ut.tag] = sanitize.Attributes{}
		}
		allow[ut.tag][ut.attr] = sanitize.AnyValue
	}
	// Ensure table wrapper tags are allowed when fuzzing table cell attributes.
	for _, t := range []string{"table", "tbody", "thead", "tfoot", "tr", "td", "th"} {
		if allow[t] == nil {
			allow[t] = sanitize.Attributes{}
		}
	}
	b := &sanitize.PolicyBuilder{
		Allow:  allow,
		URIs:   uris,
		Remove: map[sanitize.TagName]string{"script": "", "style": ""},
	}
	return b, mustBuildFuzz(b)
}

var (
	uriBuilderRelativeAllowed, uriPolicyRelativeAllowed = makeAllURIsPolicy(policies.NewURIs())
	uriBuilderRelativeBlocked, uriPolicyRelativeBlocked = func() (*sanitize.PolicyBuilder, *sanitize.Policy) {
		u := policies.NewURIs()
		u.BlockRelative = true
		return makeAllURIsPolicy(u)
	}()
	uriBuilderDefaultNil, uriPolicyDefaultNil = makeAllURIsPolicy(nil)
)

// FuzzURIAndSrcsetSmuggling targets URL validation, protocol smuggling,
// control-char/whitespace/entity obfuscation, data: MIME smuggling, srcset
// multi-entry smuggling, duplicate URI attributes, BlockRelative enforcement,
// and the default URIs==nil fail-closed blocker across every URI-bearing tag.
func FuzzURIAndSrcsetSmuggling(f *testing.F) {
	for i, u := range uriSeedCorpus {
		f.Add(uint8(i%len(allURITargets)), u, "https://example.com/ok.png")
	}

	f.Fuzz(func(t *testing.T, targetIdx uint8, rawURI string, secondURI string) {
		ut := allURITargets[int(targetIdx)%len(allURITargets)]

		// Build HTML variants: single attribute, duplicate attr (evil first),
		// duplicate attr (evil second), and unquoted.
		variants := []string{
			wrapURITag(ut, fmt.Sprintf(`%s="%s"`, ut.attr, rawURI)),
			wrapURITag(ut, fmt.Sprintf(`%s="%s" %s="%s"`, ut.attr, rawURI, ut.attr, secondURI)),
			wrapURITag(ut, fmt.Sprintf(`%s="%s" %s="%s"`, ut.attr, secondURI, ut.attr, rawURI)),
			wrapURITag(ut, fmt.Sprintf(`%s=%s onclick=alert(1)`, ut.attr, rawURI)),
		}

		for _, in := range variants {
			// 1. Default policies.NewURIs() (relative allowed)
			outRel := sanitizeChecked(t, uriPolicyRelativeAllowed, in)
			verifySanitized(t, uriBuilderRelativeAllowed, in, outRel, oracleOptions{
				allowRelative: true,
			})

			// 2. policies.NewURIs() with BlockRelative = true
			outNoRel := sanitizeChecked(t, uriPolicyRelativeBlocked, in)
			verifySanitized(t, uriBuilderRelativeBlocked, in, outNoRel, oracleOptions{
				allowRelative: false,
			})

			// 3. Policy with URIs == nil MUST block all URI-bearing attributes
			outNil := sanitizeChecked(t, uriPolicyDefaultNil, in)
			verifySanitized(t, uriBuilderDefaultNil, in, outNil, oracleOptions{
				checkNoURIs: true,
			})

			// 4. Built-in UserGeneratedContent policy
			outUGC := sanitizeChecked(t, ugcPolicy, in)
			verifySanitized(t, ugcBuilder, in, outUGC, oracleOptions{
				allowRelative: true,
			})
		}
	})
}

func wrapURITag(ut uriTarget, attrMarkup string) string {
	switch ut.tag {
	case "td", "th":
		return fmt.Sprintf("<table><tbody><tr><%s %s>cell</%s></tr></tbody></table>", ut.tag, attrMarkup, ut.tag)
	case "tr":
		return fmt.Sprintf("<table><tbody><%s %s><td>cell</td></%s></tbody></table>", ut.tag, attrMarkup, ut.tag)
	case "thead", "tbody", "tfoot":
		return fmt.Sprintf("<table><%s %s><tr><td>cell</td></tr></%s></table>", ut.tag, attrMarkup, ut.tag)
	default:
		return fmt.Sprintf("<%s %s>content</%s>", ut.tag, attrMarkup, ut.tag)
	}
}

var styleFuzzBuilder, styleFuzzPolicy = func() (*sanitize.PolicyBuilder, *sanitize.Policy) {
	safeColor := match.Or(
		match.WordsToLower("red", "green", "blue", "black", "white", "gray", "transparent"),
		match.Combine(match.Exact("#"), match.ASCIISetFrom([]byte("0123456789abcdefABCDEF")...).StepBetween(3, 6)),
	).Matcher()
	safeSize := match.Combine(match.IntegerBetween(1, 200), match.WordsToLower("px", "em", "rem", "%")).Matcher()
	safeAlign := match.WordsToLower("left", "right", "center", "justify").Matcher()

	b := &sanitize.PolicyBuilder{
		Allow: sanitize.Filter{
			"div":  sanitize.NoAttributes,
			"span": sanitize.NoAttributes,
			"p":    sanitize.NoAttributes,
			"b":    sanitize.NoAttributes,
			"u":    sanitize.NoAttributes,
		},
		Style: func(_ sanitize.TagName, st sanitize.StyleToken) bool {
			if st.Important {
				return false
			}
			switch st.Property {
			case "color":
				return safeColor(st.Expression)
			case "font-size":
				return safeSize(st.Expression)
			case "text-align":
				return safeAlign(st.Expression)
			}
			return false
		},
		Remove: map[sanitize.TagName]string{"script": "", "style": ""},
	}
	return b, mustBuildFuzz(b)
}()

// FuzzStyleAttributeSanitization targets PolicyBuilder.Style and the CSS
// declaration tokenizer against CSS injection, javascript:/data: URLs,
// expression(), -moz-binding, behavior:, @import, CSS comments/escapes,
// !important bypasses, attribute breakout, and duplicate style attributes.
func FuzzStyleAttributeSanitization(f *testing.F) {
	for i, s := range styleSeedCorpus {
		other := styleSeedCorpus[(i+1)%len(styleSeedCorpus)]
		f.Add(s, other)
	}

	opts := oracleOptions{
		allowedStyleProps: map[string]bool{
			"color":      true,
			"font-size":  true,
			"text-align": true,
		},
		forbidImportantStyle: true,
	}

	f.Fuzz(func(t *testing.T, style1 string, style2 string) {
		// Escape double quotes when testing direct style attribute values,
		// and ALSO test unescaped inputs to fuzz attribute-value breakout!
		esc1 := strings.ReplaceAll(style1, `"`, `&quot;`)
		esc2 := strings.ReplaceAll(style2, `"`, `&quot;`)

		inputs := []string{
			fmt.Sprintf(`<div style="%s">text</div>`, esc1),
			fmt.Sprintf(`<span style="%s" style="%s">text</span>`, esc1, esc2),
			fmt.Sprintf(`<b style="%s">text</b>`, style1),
			fmt.Sprintf(`<p style='%s' onclick="alert(1)">text</p>`, style1),
		}

		for _, in := range inputs {
			out := sanitizeChecked(t, styleFuzzPolicy, in)
			verifySanitized(t, styleFuzzBuilder, in, out, opts)
			verifyHostContainerIsolation(t, styleFuzzBuilder, in, out, "div", opts)

			// Idempotent security on second pass
			out2 := sanitizeChecked(t, styleFuzzPolicy, out)
			verifySanitized(t, styleFuzzBuilder, in, out2, opts)
		}
	})
}
