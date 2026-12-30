package sanitize

import (
	"iter"
	"slices"
	"strings"

	"golang.org/x/net/html"
)

// StyleFilter filters inline HTML "style" attribute declarations via
// [PolicyBuilder.Style].
//
// Always validate [StyleToken.Expression] in addition to [StyleToken.Property]
// to prevent UI redressing, overlay clickjacking, and rendering DoS.
//
// # Example using PolicyBuilder.Style:
//
//	b := &sanitize.PolicyBuilder{
//		Allow: sanitize.Filter{
//			"b": sanitize.NoAttributes,
//			"u": sanitize.NoAttributes,
//		},
//		Style: func(tag sanitize.TagName, style sanitize.StyleToken) (keep bool) {
//			if style.Important {
//				return false
//			}
//			switch style.Property {
//			case "color":
//				return style.Expression == "red" || style.Expression == "blue"
//			}
//			return false
//		},
//	}
type StyleFilter func(tag TagName, style StyleToken) (keep bool)

func sanitizeStyleAttr(tag TagName, attrs *[]html.Attribute, sf StyleFilter, onEvent func(Event)) {
	pos := -1
	out := (*attrs)[:0]
	for _, a := range *attrs {
		if a.Namespace == "" && a.Key == "style" {
			if pos != -1 {
				if onEvent != nil {
					onEvent(Event{
						Action: ActionDropped,
						Reason: ReasonDuplicateAttr,
						Tag:    tag,
						Attr:   "style",
						Value:  a.Val,
					})
				}
				continue // drop duplicate style attributes (keeping only the first)
			}
			pos = len(out)
		}
		out = append(out, a)
	}
	*attrs = out
	if pos == -1 {
		return
	}

	if sf == nil {
		(*attrs) = slices.Delete((*attrs), pos, pos+1)
		return
	}

	var onMalformed func(detail string)
	if onEvent != nil {
		onMalformed = func(detail string) {
			onEvent(Event{
				Action: ActionDropped,
				Reason: ReasonStyleMalformed,
				Tag:    tag,
				Attr:   "style",
				Detail: detail,
			})
		}
	}

	style := &(*attrs)[pos]
	style.Val = serializeStyle(func(yield func(StyleToken) bool) {
		for tok := range tokenizeStyleAttrWithHook(style.Val, onMalformed) {
			if unsafeReason := unsafeStyleReason(tok); unsafeReason != "" {
				if onEvent != nil {
					onEvent(Event{
						Action: ActionDropped,
						Reason: ReasonStyleUnsafe,
						Tag:    tag,
						Attr:   "style",
						Style:  tok,
						Detail: unsafeReason,
					})
				}
				continue
			}
			if !sf(tag, tok) {
				if onEvent != nil {
					onEvent(Event{
						Action: ActionDropped,
						Reason: ReasonStyleFilterRejected,
						Tag:    tag,
						Attr:   "style",
						Style:  tok,
					})
				}
				continue
			}
			if onEvent != nil {
				onEvent(Event{
					Action: ActionKept,
					Reason: ReasonStyleAllowed,
					Tag:    tag,
					Attr:   "style",
					Style:  tok,
				})
			}
			if !yield(tok) {
				return
			}
		}
	})
	if style.Val == "" {
		(*attrs) = slices.Delete((*attrs), pos, pos+1)
	}
}

func unsafeStyleReason(tok StyleToken) string {
	switch tok.Property {
	case "behavior", "-ms-behavior", "-moz-binding", "binding", "-o-link", "-o-link-source":
		return "disallowed property " + tok.Property
	}
	low := strings.ToLower(tok.Expression)
	for _, bad := range []string{
		"url(",
		"image-set(",
		"-webkit-image-set(",
		"image(",
		"src(",
		"attr(",
		"element(", // also blocks -moz-element(
		"expression(",
		"javascript:",
		"vbscript:",
		"data:",
		"@import",
	} {
		if strings.Contains(low, bad) {
			return "disallowed CSS construct " + bad
		}
	}
	return ""
}

/*
Strict, fail-closed parser for inline HTML "style" attributes
(https://drafts.csswg.org/css-style-attr/#syntax).

Only simple "property: value [!important]" declarations separated by ';' are
accepted. Any unexpected or structurally ambiguous syntax — CSS comments
(/* *​/), backslash escapes (\), braces ({}), @-rules, NUL/control characters,
deeply nested or unbalanced quotes/parentheses/brackets, or ';'/'!' inside
strings or groups — immediately aborts parsing and discards the rest of the
attribute rather than attempting browser-style error recovery.
*/

// StyleToken is a token obtained from parsing a style attribute.
type StyleToken struct {
	// Property is the property key, lowercased, trimmed.
	Property string
	// Expression is the property value, trimmed.
	Expression string
	// Important reports whether the expression was marked to be important.
	Important bool
}

// String formats the style declaration in canonical CSS form ("property: expression"
// with an optional " !important" suffix).
func (s StyleToken) String() string {
	v := s.Property + ": " + s.Expression
	if s.Important {
		v += " !important"
	}
	return v
}

func serializeStyle(toks iter.Seq[StyleToken]) string {
	var sb strings.Builder
	first := true
	for tok := range toks {
		if !first {
			sb.WriteString("; ")
		}
		first = false
		sb.WriteString(tok.String())
	}
	return sb.String()
}

func isCSSSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == '\f'
}

func trimCSSSpace(s string) string {
	for len(s) > 0 && isCSSSpace(s[0]) {
		s = s[1:]
	}
	for len(s) > 0 && isCSSSpace(s[len(s)-1]) {
		s = s[:len(s)-1]
	}
	return s
}

func isCSSIdentStart(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '-' || b == '_'
}

func isCSSIdentChar(b byte) bool {
	return isCSSIdentStart(b) || (b >= '0' && b <= '9')
}

func isCSSIdent(s string) bool {
	if len(s) == 0 || !isCSSIdentStart(s[0]) {
		return false
	}
	for i := 1; i < len(s); i++ {
		if !isCSSIdentChar(s[i]) {
			return false
		}
	}
	return true
}

func equalFoldASCII(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		ca, cb := a[i], b[i]
		if ca >= 'A' && ca <= 'Z' {
			ca += 'a' - 'A'
		}
		if cb >= 'A' && cb <= 'Z' {
			cb += 'a' - 'A'
		}
		if ca != cb {
			return false
		}
	}
	return true
}

const maxCSSNestingDepth = 32

func tokenizeStyleAttr(val string) iter.Seq[StyleToken] {
	return tokenizeStyleAttrWithHook(val, nil)
}

func tokenizeStyleAttrWithHook(val string, onMalformed func(detail string)) iter.Seq[StyleToken] {
	return func(yield func(StyleToken) bool) {
		malformed := func(detail string) {
			if onMalformed != nil {
				onMalformed(detail)
			}
		}

		var stack [maxCSSNestingDepth]byte
		for i := 0; i < len(val); {
			for i < len(val) && (isCSSSpace(val[i]) || val[i] == ';') {
				i++
			}
			if i >= len(val) {
				return
			}

			start := i
			var inQuote byte
			depth := 0
			for ; i < len(val); i++ {
				b := val[i]
				if b == ';' && inQuote == 0 && depth == 0 {
					break
				}
				if b == '\\' || b == '{' || b == '}' || b == 0x7f || (b < 0x20 && !isCSSSpace(b)) {
					malformed("disallowed character in style attribute")
					return
				}
				if b == '@' {
					malformed("@-rule not allowed in style attribute")
					return
				}
				if (b == '/' && i+1 < len(val) && val[i+1] == '*') ||
					(b == '*' && i+1 < len(val) && val[i+1] == '/') {
					malformed("CSS comments are not allowed in style attribute")
					return
				}
				if inQuote != 0 {
					if b == inQuote {
						inQuote = 0
					} else if b == '\n' || b == '\r' || b == '\f' || b == ';' || b == '!' {
						malformed("invalid character inside CSS string")
						return
					}
					continue
				}
				switch b {
				case '"', '\'':
					inQuote = b
				case '(':
					if depth == len(stack) {
						malformed("CSS nesting too deep")
						return
					}
					stack[depth] = ')'
					depth++
				case '[':
					if depth == len(stack) {
						malformed("CSS nesting too deep")
						return
					}
					stack[depth] = ']'
					depth++
				case ')', ']':
					if depth == 0 || stack[depth-1] != b {
						malformed("unbalanced CSS delimiter")
						return
					}
					depth--
				case '!', ';':
					if depth != 0 {
						malformed("unexpected delimiter inside CSS group")
						return
					}
				}
			}
			if inQuote != 0 || depth != 0 {
				malformed("unclosed CSS string or group")
				return
			}

			decl := val[start:i]
			if i < len(val) && val[i] == ';' {
				i++
			}
			tok, detail, ok := parseStyleDecl(decl)
			if !ok {
				malformed(detail)
				continue
			}
			if !yield(tok) {
				return
			}
		}
	}
}

func parseStyleDecl(decl string) (tok StyleToken, detail string, ok bool) {
	rawProp, rawVal, hasColon := strings.Cut(decl, ":")
	if !hasColon {
		return StyleToken{}, "missing ':' in CSS declaration", false
	}
	prop := trimCSSSpace(rawProp)
	if !isCSSIdent(prop) {
		return StyleToken{}, "invalid CSS property name", false
	}
	prop = strings.ToLower(prop)

	rawExpr, prio, hasBang := strings.Cut(rawVal, "!")
	if hasBang && !equalFoldASCII(trimCSSSpace(prio), "important") {
		return StyleToken{}, "invalid !important suffix for property " + prop, false
	}

	expr := strings.TrimSpace(rawExpr)
	if expr == "" {
		return StyleToken{}, "empty CSS expression for property " + prop, false
	}
	return StyleToken{
		Property:   prop,
		Expression: expr,
		Important:  hasBang,
	}, "", true
}
