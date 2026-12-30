package sanitize

import (
	"iter"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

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
Implementation of https://drafts.csswg.org/css-style-attr/#syntax and https://www.w3.org/TR/CSS2/grammar.html
linked by https://html.spec.whatwg.org/#the-style-attribute.

The tokenizer enforces strict security invariants:
  - CSS comments (/* ... *​/) are stripped (replaced with a single space inside
    expressions so comments cannot glue tokens together); unclosed comments abort.
  - Property names must be valid ASCII CSS identifiers ([a-zA-Z_-][a-zA-Z0-9_-]*).
  - Backslash escapes (\), NUL bytes, control characters, braces ({}), @-rules,
    and unbalanced quotes/parentheses/brackets are rejected.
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

func isCSSIdentStart(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '-' || b == '_'
}

func isCSSIdentChar(b byte) bool {
	return isCSSIdentStart(b) || (b >= '0' && b <= '9')
}

// cssCursor advances through a CSS style attribute string without manual
// index arithmetic.
type cssCursor struct {
	s string
}

func (c *cssCursor) eof() bool {
	return len(c.s) == 0
}

func (c *cssCursor) peekByte() byte {
	return c.s[0]
}

func (c *cssCursor) nextByte() byte {
	b := c.s[0]
	c.s = c.s[1:]
	return b
}

func (c *cssCursor) hasPrefix(prefix string) bool {
	return strings.HasPrefix(c.s, prefix)
}

func (c *cssCursor) consumePrefix(prefix string) bool {
	rest, ok := strings.CutPrefix(c.s, prefix)
	if !ok {
		return false
	}
	c.s = rest
	return true
}

func (c *cssCursor) consumePrefixFold(prefix string) bool {
	if len(c.s) < len(prefix) || !strings.EqualFold(c.s[:len(prefix)], prefix) {
		return false
	}
	c.s = c.s[len(prefix):]
	return true
}

func (c *cssCursor) peekRune() (r rune, size int) {
	return utf8.DecodeRuneInString(c.s)
}

func (c *cssCursor) nextRune() (r rune, ok bool) {
	if c.eof() {
		return 0, false
	}
	r, size := utf8.DecodeRuneInString(c.s)
	c.s = c.s[size:]
	return r, true
}

// consumeComment consumes a CSS comment starting at the cursor.
// It returns consumed=true if a comment started at the cursor, and closed=false
// if the comment was unterminated (exhausting the cursor).
func (c *cssCursor) consumeComment() (consumed, closed bool) {
	if !c.consumePrefix("/*") {
		return false, true
	}
	_, after, found := strings.Cut(c.s, "*/")
	if !found {
		c.s = ""
		return true, false
	}
	c.s = after
	return true, true
}

// skipSpaceAndComments skips whitespace and CSS comments.
// Returns false if an unclosed comment is encountered.
func (c *cssCursor) skipSpaceAndComments() bool {
	for !c.eof() {
		if consumed, closed := c.consumeComment(); consumed {
			if !closed {
				return false
			}
			continue
		}
		r, size := c.peekRune()
		if size == 0 || !unicode.IsSpace(r) {
			break
		}
		c.s = c.s[size:]
	}
	return true
}

func (c *cssCursor) readIdent() string {
	start := c.s
	if c.eof() || !isCSSIdentStart(c.peekByte()) {
		return ""
	}
	c.nextByte()
	for !c.eof() && isCSSIdentChar(c.peekByte()) {
		c.nextByte()
	}
	return start[:len(start)-len(c.s)]
}

// skipMalformedDecl advances past a malformed declaration (or at-rule block)
// to the start of the next declaration. Exhausts the cursor if the input ends
// or contains an unclosed comment/string/block.
func (c *cssCursor) skipMalformedDecl(isAtRule bool) {
	c.skipMalformedDeclFrom(isAtRule, 0, 0, 0)
}

func (c *cssCursor) skipMalformedDeclFrom(isAtRule bool, inQuote byte, parenDepth, bracketDepth int) {
	var braceDepth int
	for !c.eof() {
		if inQuote != 0 {
			switch c.nextByte() {
			case '\\':
				if !c.eof() {
					c.nextByte()
				}
			case inQuote, '\n', '\r', '\f':
				inQuote = 0
			}
			continue
		}
		if consumed, closed := c.consumeComment(); consumed {
			if !closed {
				return
			}
			continue
		}
		switch b := c.nextByte(); b {
		case '"', '\'':
			inQuote = b
		case '{':
			braceDepth++
		case '}':
			if braceDepth > 0 {
				braceDepth--
				if isAtRule && braceDepth == 0 && parenDepth == 0 && bracketDepth == 0 {
					return
				}
			}
		case '(':
			parenDepth++
		case ')':
			if parenDepth > 0 {
				parenDepth--
			}
		case '[':
			bracketDepth++
		case ']':
			if bracketDepth > 0 {
				bracketDepth--
			}
		case ';':
			if braceDepth == 0 && parenDepth == 0 && bracketDepth == 0 {
				return
			}
		}
	}
}

// parsePrio parses the text after '!' up to ';' or EOF.
// Returns true if it matches "important" (case-insensitively) with only
// optional whitespace/comments around it.
func (c *cssCursor) parsePrio() bool {
	if !c.skipSpaceAndComments() {
		return false
	}
	if !c.consumePrefixFold("important") {
		c.skipMalformedDecl(false)
		return false
	}
	if !c.skipSpaceAndComments() {
		return false
	}
	if c.eof() || c.consumePrefix(";") {
		return true
	}
	c.skipMalformedDecl(false)
	return false
}

// parseExpr parses the expression (and optional !important) after ':'.
func (c *cssCursor) parseExpr() (expr string, important bool, valid bool) {
	var (
		sb           strings.Builder
		inQuote      byte
		parenDepth   int
		bracketDepth int
	)
	for !c.eof() {
		if inQuote != 0 {
			r, ok := c.nextRune()
			if !ok {
				return "", false, false
			}
			if r == rune(inQuote) {
				inQuote = 0
				sb.WriteRune(r)
				continue
			}
			if r == '\n' || r == '\r' || r == '\f' {
				// Unescaped newline terminates a CSS string token.
				c.skipMalformedDeclFrom(false, 0, parenDepth, bracketDepth)
				return "", false, false
			}
			if r == '\\' {
				if !c.eof() {
					c.nextByte()
				}
				c.skipMalformedDeclFrom(false, inQuote, parenDepth, bracketDepth)
				return "", false, false
			}
			if r == '\x00' || r < 0x20 || r == 0x7f || r == ';' || r == '!' {
				c.skipMalformedDeclFrom(false, inQuote, parenDepth, bracketDepth)
				return "", false, false
			}
			sb.WriteRune(r)
			continue
		}

		if consumed, closed := c.consumeComment(); consumed {
			if !closed {
				return "", false, false
			}
			// Replace comments with a single space so comments cannot fuse
			// adjacent tokens into a different token (e.g. u/**/rl(...)).
			sb.WriteByte(' ')
			continue
		}

		// Peek first so '{' remains visible to skipMalformedDecl.
		r, _ := c.peekRune()
		if r == '\\' || r == '\x00' || r == '{' || r == '}' || r == '@' {
			c.skipMalformedDeclFrom(false, 0, parenDepth, bracketDepth)
			return "", false, false
		}
		r, _ = c.nextRune()
		switch {
		case r == '"' || r == '\'':
			inQuote = byte(r)
			sb.WriteRune(r)
		case r == '(':
			parenDepth++
			sb.WriteRune(r)
		case r == ')':
			if parenDepth == 0 {
				c.skipMalformedDeclFrom(false, 0, 0, bracketDepth)
				return "", false, false
			}
			parenDepth--
			sb.WriteRune(r)
		case r == '[':
			bracketDepth++
			sb.WriteRune(r)
		case r == ']':
			if bracketDepth == 0 {
				c.skipMalformedDeclFrom(false, 0, parenDepth, 0)
				return "", false, false
			}
			bracketDepth--
			sb.WriteRune(r)
		case (r < 0x20 && r != '\t' && r != '\n' && r != '\r' && r != '\f') || r == 0x7f:
			c.skipMalformedDeclFrom(false, 0, parenDepth, bracketDepth)
			return "", false, false
		case r == ';':
			if parenDepth != 0 || bracketDepth != 0 {
				c.skipMalformedDeclFrom(false, 0, parenDepth, bracketDepth)
				return "", false, false
			}
			expr = strings.TrimSpace(sb.String())
			return expr, false, expr != ""
		case r == '!':
			if parenDepth != 0 || bracketDepth != 0 {
				c.skipMalformedDeclFrom(false, 0, parenDepth, bracketDepth)
				return "", false, false
			}
			if !c.parsePrio() {
				return "", false, false
			}
			expr = strings.TrimSpace(sb.String())
			return expr, true, expr != ""
		default:
			sb.WriteRune(r)
		}
	}
	if inQuote != 0 || parenDepth != 0 || bracketDepth != 0 {
		return "", false, false
	}
	expr = strings.TrimSpace(sb.String())
	return expr, false, expr != ""
}

func tokenizeStyleAttr(val string) iter.Seq[StyleToken] {
	return tokenizeStyleAttrWithHook(val, nil)
}

func tokenizeStyleAttrWithHook(val string, onMalformed func(detail string)) iter.Seq[StyleToken] {
	return func(yield func(StyleToken) bool) {
		c := &cssCursor{s: val}
		for !c.eof() {
			if !c.skipSpaceAndComments() {
				if onMalformed != nil {
					onMalformed("unclosed CSS comment")
				}
				return
			}
			if c.eof() {
				return
			}
			if c.consumePrefix(";") {
				continue
			}
			if c.hasPrefix("@") {
				if onMalformed != nil {
					onMalformed("@-rule not allowed in style attribute")
				}
				c.skipMalformedDecl(true)
				continue
			}
			ident := c.readIdent()
			if ident == "" {
				if onMalformed != nil {
					onMalformed("invalid CSS property name")
				}
				c.skipMalformedDecl(false)
				continue
			}
			prop := strings.ToLower(ident)
			if !c.skipSpaceAndComments() {
				if onMalformed != nil {
					onMalformed("unclosed CSS comment after property " + prop)
				}
				return
			}
			if c.eof() {
				if onMalformed != nil {
					onMalformed("missing ':' after property " + prop)
				}
				return
			}
			if !c.consumePrefix(":") {
				if onMalformed != nil {
					onMalformed("missing ':' after property " + prop)
				}
				c.skipMalformedDecl(false)
				continue
			}
			expr, important, valid := c.parseExpr()
			if !valid {
				if onMalformed != nil {
					onMalformed("invalid CSS expression for property " + prop)
				}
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
