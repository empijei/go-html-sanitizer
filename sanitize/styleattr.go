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
// properties and expressions.
//
// For most policies, prefer setting [Policy.Style] directly instead of combining
// StyleAttribute with "style": nil in [Policy.Allow], so the policy fails closed
// even if modifiers are omitted or reordered.
//
// Always validate [StyleToken.Expression] in addition to [StyleToken.Property]
// to prevent UI redressing, overlay clickjacking, and rendering DoS.
//
// # Example using Policy.Style:
//
//	p := &sanitize.Policy{
//		Allow: sanitize.Filter{
//			"b": nil,
//			"u": nil,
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
func StyleAttribute(sf StyleFilter) AttributeModifier {
	return func(tag TagName, attrs *[]html.Attribute) {
		sanitizeStyleAttr(tag, attrs, sf)
	}
}

func sanitizeStyleAttr(tag TagName, attrs *[]html.Attribute, sf StyleFilter) {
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

	if sf == nil {
		(*attrs) = slices.Delete((*attrs), pos, pos+1)
		return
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

func isUnsafeStyleToken(tok StyleToken) bool {
	switch tok.Property {
	case "behavior", "-ms-behavior", "-moz-binding", "binding", "-o-link", "-o-link-source":
		return true
	}
	low := strings.ToLower(tok.Expression)
	for _, bad := range []string{
		"url(",
		"image-set(",
		"-webkit-image-set(",
		"image(",
		"src(",
		"attr(",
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
	c.skipMalformedDeclFrom(isAtRule, 0, 0)
}

func (c *cssCursor) skipMalformedDeclFrom(isAtRule bool, inQuote byte, parenDepth int) {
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
				if isAtRule && braceDepth == 0 && parenDepth == 0 {
					return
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
		sb         strings.Builder
		inQuote    byte
		parenDepth int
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
				c.skipMalformedDeclFrom(false, 0, parenDepth)
				return "", false, false
			}
			if r == '\\' {
				if !c.eof() {
					c.nextByte()
				}
				c.skipMalformedDeclFrom(false, inQuote, parenDepth)
				return "", false, false
			}
			if r == '\x00' || r < 0x20 || r == 0x7f || r == ';' || r == '!' {
				c.skipMalformedDeclFrom(false, inQuote, parenDepth)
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
			c.skipMalformedDeclFrom(false, 0, parenDepth)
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
				c.skipMalformedDeclFrom(false, 0, 0)
				return "", false, false
			}
			parenDepth--
			sb.WriteRune(r)
		case (r < 0x20 && r != '\t' && r != '\n' && r != '\r' && r != '\f') || r == 0x7f:
			c.skipMalformedDeclFrom(false, 0, parenDepth)
			return "", false, false
		case r == ';':
			if parenDepth != 0 {
				c.skipMalformedDeclFrom(false, 0, parenDepth)
				return "", false, false
			}
			expr = strings.TrimSpace(sb.String())
			return expr, false, expr != ""
		case r == '!':
			if parenDepth != 0 {
				c.skipMalformedDeclFrom(false, 0, parenDepth)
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
	if inQuote != 0 || parenDepth != 0 {
		return "", false, false
	}
	expr = strings.TrimSpace(sb.String())
	return expr, false, expr != ""
}

func tokenizeStyleAttr(val string) iter.Seq[StyleToken] {
	return func(yield func(StyleToken) bool) {
		c := &cssCursor{s: val}
		for !c.eof() {
			if !c.skipSpaceAndComments() || c.eof() {
				return
			}
			if c.consumePrefix(";") {
				continue
			}
			if c.hasPrefix("@") {
				c.skipMalformedDecl(true)
				continue
			}
			ident := c.readIdent()
			if ident == "" {
				c.skipMalformedDecl(false)
				continue
			}
			prop := strings.ToLower(ident)
			if !c.skipSpaceAndComments() || c.eof() {
				return
			}
			if !c.consumePrefix(":") {
				c.skipMalformedDecl(false)
				continue
			}
			expr, important, valid := c.parseExpr()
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
