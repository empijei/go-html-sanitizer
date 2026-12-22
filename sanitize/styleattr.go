package sanitize

import (
	"iter"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/html"
)

// StyleFilter allows to filter style attribute values.
type StyleFilter func(tag TagName, style StyleToken) (keep bool)

// StyleAttribute is a helper to create attribute modifiers that sanitize the "style"
// attribute, scanning each token and allowing for fine-grained filtering on style
// properties.
//
// # Full Example: Allow specific properties on specific tags.
//
//	p := &sanitize.Policy{
//		Allow: map[sanitize.TagName]map[sanitize.AttributeName]sanitize.AttributeFilter{
//			"b":              nil,
//			"u":              nil,
//			sanitize.AllTags: {"style": nil}, // "style" must be allowed for this to work.
//			// [...] Rest of the policy
//		},
//		ModifyAttributes: map[sanitize.TagName][]sanitize.AttributeModifier{
//			sanitize.AllTags: {
//				sanitize.StyleAttribute(func(tag sanitize.TagName, style sanitize.StyleToken) (keep bool) {
//					switch tag {
//					case "u", "b":
//						// Allow "color" and "font-size" on tag "u" and "b".
//						switch style.Property {
//						case "color", "font-size":
//							return true
//						}
//					}
//					return false
//				}),
//			},
//		},
//	}
//
// # Example: Allow properties on all tags, but only if not important.
//
//	sanitize.StyleAttribute(func(tag sanitize.TagName, style sanitize.StyleToken) (keep bool) {
//		if style.Important {
//			return false
//		}
//		switch style.Property {
//		case "font-size":
//			return true
//		// [...] Rest of the allowlist.
//		}
//		return false
//	}
func StyleAttribute(sf StyleFilter) AttributeModifier {
	return func(tag TagName, attrs *[]html.Attribute) {
		pos := -1
		for i, a := range *attrs {
			if a.Namespace != "" || a.Key != "style" {
				continue
			}
			pos = i
			break
		}
		if pos == -1 {
			return
		}

		// Drop any duplicate style attributes (keeping only the first)
		// in case this modifier is invoked directly before deduplication.
		if pos+1 < len(*attrs) {
			rest := slices.DeleteFunc((*attrs)[pos+1:], func(a html.Attribute) bool {
				return a.Namespace == "" && a.Key == "style"
			})
			*attrs = (*attrs)[:pos+1+len(rest)]
		}

		style := &(*attrs)[pos]
		style.Val = serializeStyle(func(yield func(StyleToken) bool) {
			for tok := range tokenizeStyleAttr(style.Val) {
				if isUnsafeStyleToken(tok) {
					continue
				}
				if !sf(tag, tok) {
					continue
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
}

func isUnsafeStyleToken(tok StyleToken) bool {
	switch tok.Property {
	case "behavior", "-moz-binding":
		return true
	}
	low := strings.ToLower(tok.Expression)
	for _, bad := range []string{
		"url(",
		"image-set(",
		"-webkit-image-set(",
		"expression(",
		"javascript:",
		"vbscript:",
		"data:",
		"@import",
	} {
		if strings.Contains(low, bad) {
			return true
		}
	}
	return false
}

/*
Implementation of https://drafts.csswg.org/css-style-attr/#syntax and https://www.w3.org/TR/CSS2/grammar.html
linked by https://html.spec.whatwg.org/#the-style-attribute.

The tokenizer enforces strict security invariants:
  - CSS comments (/* ... *​/) are stripped (replaced with a single space inside
    expressions so comments cannot glue tokens together); unclosed comments abort.
  - Property names must be valid ASCII CSS identifiers ([a-zA-Z_-][a-zA-Z0-9_-]*).
  - Backslash escapes (\), NUL bytes, control characters, braces ({}), @-rules,
    and unbalanced quotes/parentheses are rejected.
  - !important is matched case-insensitively and tolerates interleaved whitespace/comments.
  - Malformed declarations are discarded up to the next top-level semicolon.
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

func (s *StyleToken) String() string {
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

func isCSSIdentStart(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '-' || b == '_'
}

func isCSSIdentChar(b byte) bool {
	return isCSSIdentStart(b) || (b >= '0' && b <= '9')
}

// skipSpaceAndComments skips whitespace and CSS comments.
// Returns ok == false if an unclosed comment is encountered.
func skipSpaceAndComments(s string) (rem string, ok bool) {
	pos := 0
	for pos < len(s) {
		if pos+1 < len(s) && s[pos] == '/' && s[pos+1] == '*' {
			end := strings.Index(s[pos+2:], "*/")
			if end < 0 {
				return "", false
			}
			pos += 2 + end + 2
			continue
		}
		r, size := utf8.DecodeRuneInString(s[pos:])
		if size == 0 || !unicode.IsSpace(r) {
			break
		}
		pos += size
	}
	return s[pos:], true
}

// skipMalformedDecl advances past a malformed declaration (or at-rule block)
// to the start of the next declaration. Returns "" if input ends or contains
// an unclosed comment/string/block.
func skipMalformedDecl(s string, isAtRule bool) string {
	var (
		inQuote    byte
		braceDepth int
		parenDepth int
	)
	for i := 0; i < len(s); {
		b := s[i]
		if inQuote != 0 {
			if b == '\\' {
				i += 2
				continue
			}
			if b == inQuote {
				inQuote = 0
			}
			i++
			continue
		}
		if b == '/' && i+1 < len(s) && s[i+1] == '*' {
			end := strings.Index(s[i+2:], "*/")
			if end < 0 {
				return ""
			}
			i += 2 + end + 2
			continue
		}
		switch b {
		case '"', '\'':
			inQuote = b
		case '{':
			braceDepth++
		case '}':
			if braceDepth > 0 {
				braceDepth--
				if isAtRule && braceDepth == 0 && parenDepth == 0 {
					return s[i+1:]
				}
			}
		case '(':
			parenDepth++
		case ')':
			if parenDepth > 0 {
				parenDepth--
			}
		case ';':
			if braceDepth == 0 && parenDepth == 0 {
				return s[i+1:]
			}
		}
		i++
	}
	return ""
}

// parsePrio parses the text after '!' up to ';' or EOF.
// Returns valid == true if it matches "important" (case-insensitively) with
// only optional whitespace/comments around it.
func parsePrio(s string) (rem string, valid bool) {
	s, ok := skipSpaceAndComments(s)
	if !ok {
		return "", false
	}
	const kw = "important"
	if len(s) < len(kw) || !strings.EqualFold(s[:len(kw)], kw) {
		return skipMalformedDecl(s, false), false
	}
	s = s[len(kw):]
	s, ok = skipSpaceAndComments(s)
	if !ok {
		return "", false
	}
	if s == "" {
		return "", true
	}
	if s[0] == ';' {
		return s[1:], true
	}
	return skipMalformedDecl(s, false), false
}

// parseExpr parses the expression (and optional !important) after ':'.
func parseExpr(s string) (expr string, important bool, rem string, valid bool) {
	var (
		sb         strings.Builder
		inQuote    byte
		parenDepth int
		pos        int
	)
	for pos < len(s) {
		if inQuote != 0 {
			r, size := utf8.DecodeRuneInString(s[pos:])
			if size == 0 {
				return "", false, "", false
			}
			pos += size
			if r == rune(inQuote) {
				inQuote = 0
				sb.WriteRune(r)
				continue
			}
			if r == '\\' || r == '\x00' || r == '\n' || r == '\r' || r == '\f' || r == ';' || r == '!' {
				return "", false, skipMalformedDecl(s[pos:], false), false
			}
			sb.WriteRune(r)
			continue
		}

		if s[pos] == '/' && pos+1 < len(s) && s[pos+1] == '*' {
			end := strings.Index(s[pos+2:], "*/")
			if end < 0 {
				return "", false, "", false
			}
			// Replace comments with a single space so comments cannot fuse
			// adjacent tokens into a different token (e.g. u/**/rl(...)).
			sb.WriteByte(' ')
			pos += 2 + end + 2
			continue
		}

		r, size := utf8.DecodeRuneInString(s[pos:])
		if size == 0 {
			break
		}
		pos += size
		switch {
		case r == '"' || r == '\'':
			inQuote = byte(r)
			sb.WriteRune(r)
		case r == '(':
			parenDepth++
			sb.WriteRune(r)
		case r == ')':
			if parenDepth == 0 {
				return "", false, skipMalformedDecl(s[pos:], false), false
			}
			parenDepth--
			sb.WriteRune(r)
		case r == '\\' || r == '\x00' || r == '{' || r == '}' || r == '@':
			return "", false, skipMalformedDecl(s[pos-size:], false), false
		case r < 0x20 && r != '\t' && r != '\n' && r != '\r' && r != '\f':
			return "", false, skipMalformedDecl(s[pos:], false), false
		case r == ';':
			if parenDepth != 0 {
				return "", false, s[pos:], false
			}
			expr = strings.TrimSpace(sb.String())
			return expr, false, s[pos:], expr != ""
		case r == '!':
			if parenDepth != 0 {
				return "", false, skipMalformedDecl(s[pos:], false), false
			}
			rem, ok := parsePrio(s[pos:])
			if !ok {
				return "", false, rem, false
			}
			expr = strings.TrimSpace(sb.String())
			return expr, true, rem, expr != ""
		default:
			sb.WriteRune(r)
		}
	}
	if inQuote != 0 || parenDepth != 0 {
		return "", false, "", false
	}
	expr = strings.TrimSpace(sb.String())
	return expr, false, "", expr != ""
}

func tokenizeStyleAttr(val string) iter.Seq[StyleToken] {
	return func(yield func(StyleToken) bool) {
		s := val
		for len(s) > 0 {
			var ok bool
			s, ok = skipSpaceAndComments(s)
			if !ok || len(s) == 0 {
				return
			}
			if s[0] == ';' {
				s = s[1:]
				continue
			}
			if s[0] == '@' {
				s = skipMalformedDecl(s, true)
				continue
			}
			if !isCSSIdentStart(s[0]) {
				s = skipMalformedDecl(s, false)
				continue
			}
			end := 1
			for end < len(s) && isCSSIdentChar(s[end]) {
				end++
			}
			prop := strings.ToLower(s[:end])
			rest, ok := skipSpaceAndComments(s[end:])
			if !ok {
				return
			}
			if len(rest) == 0 {
				return
			}
			if rest[0] != ':' {
				s = skipMalformedDecl(rest, false)
				continue
			}
			expr, important, next, valid := parseExpr(rest[1:])
			s = next
			if !valid {
				continue
			}
			if !yield(StyleToken{
				Property:   prop,
				Expression: expr,
				Important:  important,
			}) {
				return
			}
		}
	}
}
