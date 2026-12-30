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
	case '"', '\'', '&', '<', '>', 0x7f,
		'\u061c', // Arabic Letter Mark
		'\u200e', // Left-To-Right Mark
		'\u200f': // Right-To-Left Mark
		return false
	}
	if r < 0x20 && r != '\t' && r != '\n' && r != '\r' {
		return false
	}
	// Reject Unicode BiDi override/embedding/isolate control characters.
	if (r >= '\u202a' && r <= '\u202e') || (r >= '\u2066' && r <= '\u2069') {
		return false
	}
	return true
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
	safeASCIIRune     = asciiTable(SafeRune)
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
				match.ASCIISetWhiteSpace().StepBetween(1, math.MaxInt64),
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
)

// Dir matches the "dir" attribute values: "rtl" or "ltr".
var Dir = match.WordsToLower("rtl", "ltr").Matcher()

// Lang matches language codes (2 to 20 ASCII letters or hyphens).
var Lang = match.ASCIISetLetters().Insert('-').StepBetween(2, 20).Matcher() //nolint: mnd // Carried over from bluemonday.

// FreeText matches text composed of [SafeRune] characters (or empty).
var FreeText match.Matcher = func(s string) bool {
	return matchAllRunes(s, &safeASCIIRune, SafeRune)
}

// Name matches non-empty alphanumeric characters, dashes, and underscores.
var Name match.Matcher = func(s string) bool {
	return len(s) > 0 && matchAllRunes(s, &nameASCIIRune, isNameRune)
}

// Coords matches comma-separated integer coordinate strings (e.g., "1", "10,2", "2,30,4").
var Coords = match.Combine(match.Integer(),
	match.Opt(
		match.Repeat(0, math.MaxInt32,
			match.Combine(
				match.Exact(","), match.Integer())),
	)).Matcher()

// SpaceSeparatedTokens matches non-empty alphanumeric characters, dashes, underscores, and whitespace.
var SpaceSeparatedTokens match.Matcher = func(s string) bool {
	return len(s) > 0 && matchAllRunes(s, &spaceSepASCIIRune, isSpaceSeparatedTokenRune)
}

// Rel matches space-separated link relationship tokens (e.g., "nofollow", "noopener").
var Rel match.Matcher = func(s string) bool {
	if s == "nofollow noreferrer ugc" {
		return true
	}
	return relMatcher(s)
}

// Shapes matches the "shape" attribute values: "default", "circle", "rect", "poly".
var Shapes = match.WordsToLower("default", "circle", "rect", "poly").Matcher()

// ID matches non-empty HTML "id" attribute values (composed of non-space [SafeRune] characters).
var ID match.Matcher = func(s string) bool {
	return len(s) > 0 && matchAllRunes(s, &idASCIIRune, isIDRune)
}

// UseMap matches "#" followed by a non-empty [ID].
var UseMap match.Matcher = func(s string) bool {
	return len(s) > 1 && s[0] == '#' && matchAllRunes(s[1:], &idASCIIRune, isIDRune)
}

// TimeISO8601 matches ISO 8601-like date-time strings.
var TimeISO8601 = match.CombineEager(
	stepTimeYYYY,
	stepTimeMM,
	stepTimeDD,
	stepTimehh,
	stepTimemmss,
	stepTimemmss,
	match.Opt(stepTimeSfraction),
	stepTimeZoneDelta,
).Matcher()

// Open matches an empty string or "open" (case-insensitively), for boolean attributes like "open".
var Open = match.WordsToLower("", "open").Matcher()

// ListType matches list style types ("circle", "disc", "square", "a", "A", "i", "I", "1").
var ListType = match.WordsToLower("circle", "disc", "square", "a", "A", "i", "I", "1").Matcher()

// ImgAlign matches image alignment values (e.g., "left", "right", "top", "middle", "bottom").
var ImgAlign = match.WordsToLower("left", "right", "top", "texttop", "middle", "absmiddle", "baseline", "bottom", "absbottom").Matcher()

// NumberOrPercent matches non-negative ASCII integers or percentages (e.g., "10", "100%").
var NumberOrPercent = match.CombineEager(match.NonNegativeInteger(), match.Exact("%")).Matcher()

// CellAlign matches table cell horizontal alignment values ("center", "justify", "left", "right", "char").
var CellAlign = match.WordsToLower("center", "justify", "left", "right", "char").Matcher()

// CellVerticalAlign matches table cell vertical alignment values ("baseline", "bottom", "middle", "top").
var CellVerticalAlign = match.WordsToLower("baseline", "bottom", "middle", "top").Matcher()

// THScope matches table header scope values ("row", "col", "rowgroup", "colgroup").
var THScope = match.WordsToLower("row", "col", "rowgroup", "colgroup").Matcher()

// NoWrap matches an empty string or "nowrap" (case-insensitively).
var NoWrap = match.WordsToLower("", "nowrap").Matcher()
