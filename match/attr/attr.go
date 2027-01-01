// Package attr provides matchers for common HTML attribute values.
package attr

import (
	"math"
	"unicode"
	"unicode/utf8"

	"github.com/empijei/go-html-sanitizer/match"
)

// SafeRune reports whether r is safe to include in free-text HTML attribute
// values (excluding HTML special characters, ASCII control characters other
// than tab/LF/CR, and Unicode BiDi control characters).
func SafeRune(r rune) bool {
	switch r {
	case '"', '\'', '&', '<', '>', 0x7f:
		return false
	}
	if r < 0x20 && r != '\t' && r != '\n' && r != '\r' {
		return false
	}
	return !unicode.Is(unicode.Bidi_Control, r)
}

func isFreeTextRune(r rune) bool {
	if r == '"' || r == '\'' || r == '&' {
		return true
	}
	return SafeRune(r)
}

func isIDRune(r rune) bool {
	return SafeRune(r) && !unicode.IsSpace(r)
}

func isNameRune(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsNumber(r) || unicode.Is(unicode.Dash, r) || r == '_'
}

func isSpaceSeparatedTokenRune(r rune) bool {
	return isNameRune(r) || unicode.IsSpace(r)
}

func asciiTable(pred func(rune) bool) [128]bool {
	var t [128]bool
	for b := range 128 {
		t[b] = pred(rune(b))
	}
	return t
}

func matchAllRunes(s string, ascii *[128]bool, fallback func(rune) bool) bool {
	for i := 0; i < len(s); {
		b := s[i]
		if b < utf8.RuneSelf {
			if !ascii[b] {
				return false
			}
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if !fallback(r) {
			return false
		}
		i += size
	}
	return true
}

var (
	freeTextASCIIRune = asciiTable(isFreeTextRune)
	idASCIIRune       = asciiTable(isIDRune)
	nameASCIIRune     = asciiTable(isNameRune)
	spaceSepASCIIRune = asciiTable(isSpaceSeparatedTokenRune)

	// relToks lists safe hyperlink relationship tokens valid on <a> and <area>
	// (excluding "opener" and <link>-only resource-fetching tokens such as
	// "stylesheet", "preload", "modulepreload", "prefetch", "preconnect",
	// "prerender", "manifest", and "icon").
	relToks = []string{
		"alternate", "author", "bookmark", "external", "help", "license", "me",
		"next", "nofollow", "noopener", "noreferrer", "prev", "privacy-policy",
		"search", "tag", "terms-of-service", "ugc",
	}
	stepRelTok = match.WordsToLower(relToks...)
	relMatcher = match.Combine(
		stepRelTok,
		match.Opt(match.Repeat(1, uint(len(relToks)),
			match.Combine(
				match.ASCIISetWhiteSpace().Step(),
				stepRelTok,
			)))).Matcher()

	stepTimeYYYY      = match.ASCIISetNumbers().StepBetween(4, 4)
	stepTimeMM        = match.Combine(match.Exact("-"), match.NonNegativeIntBetween(1, 12))
	stepTimeDD        = match.Combine(match.Exact("-"), match.NonNegativeIntBetween(1, 31))
	stepTimehh        = match.Combine(match.Exact("T"), match.NonNegativeIntBetween(0, 23))
	stepTimemmss      = match.Combine(match.Exact(":"), match.NonNegativeIntBetween(0, 59))
	stepTimeSfraction = match.Combine(match.Exact("."), match.ASCIISetNumbers().Step())
	stepTimeZoneDelta = match.Or(
		match.Exact("Z"),
		match.Combine(match.Words("-", "+"), match.NonNegativeIntBetween(0, 23), stepTimemmss),
	)

	dirMatcher = match.WordsToLower("rtl", "ltr", "auto").Matcher()
	// BCP 47 language tag structure: primary subtag (2-8 ASCII letters) followed
	// by up to 4 subtags of 1-8 ASCII letters or digits separated by '-'.
	langMatcher = match.Combine(
		match.ASCIISetLetters().StepBetween(2, 8),
		match.Repeat(0, 4, match.Combine(
			match.Exact("-"),
			match.ASCIISetLettersAndNumbers().StepBetween(1, 8),
		)),
	).Matcher()
	coordsMatcher = match.Combine(
		match.Integer(),
		match.Repeat(0, math.MaxInt32,
			match.Combine(match.Exact(","), match.Integer())),
	).Matcher()
	shapesMatcher      = match.WordsToLower("default", "circle", "rect", "poly").Matcher()
	timeISO8601Matcher = match.CombineEager(
		stepTimeYYYY,
		stepTimeMM,
		stepTimeDD,
		stepTimehh,
		stepTimemmss,
		stepTimemmss,
		match.Opt(stepTimeSfraction),
		stepTimeZoneDelta,
	).Matcher()
	openMatcher              = match.WordsToLower("", "open").Matcher()
	listTypeMatcher          = match.WordsToLower("circle", "disc", "square", "a", "A", "i", "I", "1").Matcher()
	imgAlignMatcher          = match.WordsToLower("left", "right", "top", "texttop", "middle", "absmiddle", "baseline", "bottom", "absbottom").Matcher()
	numberOrPercentMatcher   = match.CombineEager(match.NonNegativeInteger(), match.Exact("%")).Matcher()
	cellAlignMatcher         = match.WordsToLower("center", "justify", "left", "right", "char").Matcher()
	cellVerticalAlignMatcher = match.WordsToLower("baseline", "bottom", "middle", "top").Matcher()
	thScopeMatcher           = match.WordsToLower("row", "col", "rowgroup", "colgroup").Matcher()
	noWrapMatcher            = match.WordsToLower("", "nowrap").Matcher()
)

// Dir matches the HTML "dir" attribute values: "rtl", "ltr", or "auto" (case-insensitively).
func Dir(s string) bool { return dirMatcher(s) }

// Lang matches BCP 47-style language codes (e.g., "en", "en-US", "es-419", "zh-Hans-CN").
func Lang(s string) bool { return len(s) <= 35 && langMatcher(s) }

// FreeText matches free-text HTML attribute values (or empty), allowing
// [SafeRune] characters plus quotes and ampersands ('"', '\'', '&') while
// still blocking '<', '>', control characters, and Unicode BiDi controls.
func FreeText(s string) bool { return matchAllRunes(s, &freeTextASCIIRune, isFreeTextRune) }

// Name matches non-empty alphanumeric characters, dashes, and underscores.
func Name(s string) bool { return len(s) > 0 && matchAllRunes(s, &nameASCIIRune, isNameRune) }

// Coords matches comma-separated integer coordinate strings (e.g., "1", "10,2", "2,30,4").
func Coords(s string) bool { return coordsMatcher(s) }

// SpaceSeparatedTokens matches non-empty alphanumeric characters, dashes, underscores, and whitespace.
func SpaceSeparatedTokens(s string) bool {
	return len(s) > 0 && matchAllRunes(s, &spaceSepASCIIRune, isSpaceSeparatedTokenRune)
}

// Rel matches space-separated link relationship tokens (e.g., "nofollow", "noopener").
func Rel(s string) bool {
	if s == "nofollow noreferrer ugc" {
		return true
	}
	return relMatcher(s)
}

// Shapes matches the "shape" attribute values: "default", "circle", "rect", "poly".
func Shapes(s string) bool { return shapesMatcher(s) }

// ID matches non-empty HTML "id" attribute values (composed of non-space [SafeRune] characters).
func ID(s string) bool { return len(s) > 0 && matchAllRunes(s, &idASCIIRune, isIDRune) }

// UseMap matches "#" followed by a non-empty [ID].
func UseMap(s string) bool {
	return len(s) > 1 && s[0] == '#' && matchAllRunes(s[1:], &idASCIIRune, isIDRune)
}

// TimeISO8601 matches ISO 8601-like date-time strings.
func TimeISO8601(s string) bool { return timeISO8601Matcher(s) }

// Open matches an empty string or "open" (case-insensitively), for boolean attributes like "open".
func Open(s string) bool { return openMatcher(s) }

// ListType matches list style types ("circle", "disc", "square", "a", "A", "i", "I", "1").
func ListType(s string) bool { return listTypeMatcher(s) }

// ImgAlign matches image alignment values (e.g., "left", "right", "top", "middle", "bottom").
func ImgAlign(s string) bool { return imgAlignMatcher(s) }

// NumberOrPercent matches non-negative ASCII integers or percentages (e.g., "10", "100%").
func NumberOrPercent(s string) bool { return numberOrPercentMatcher(s) }

// CellAlign matches table cell horizontal alignment values ("center", "justify", "left", "right", "char").
func CellAlign(s string) bool { return cellAlignMatcher(s) }

// CellVerticalAlign matches table cell vertical alignment values ("baseline", "bottom", "middle", "top").
func CellVerticalAlign(s string) bool { return cellVerticalAlignMatcher(s) }

// THScope matches table header scope values ("row", "col", "rowgroup", "colgroup").
func THScope(s string) bool { return thScopeMatcher(s) }

// NoWrap matches an empty string or "nowrap" (case-insensitively).
func NoWrap(s string) bool { return noWrapMatcher(s) }
