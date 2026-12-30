package match_test

import (
	"math"
	"testing"

	"github.com/empijei/go-html-sanitizer/match"
)

var (
	Degrees = match.IntegerBetween(-360, +360)
	Byte    = match.IntegerBetween(0, 255)
	RGB     = match.CombineOptSpace(
		match.Exact("("),
		Byte, match.Exact(","),
		Byte, match.Exact(","),
		Byte, match.Exact(")"),
	)
)

func check(t *testing.T, m match.Step, in string, want bool) {
	t.Helper()
	if got := m.Matcher()(in); got != want {
		t.Errorf("match.Check(%q) want %v got %v", in, want, got)
	}
}

func TestNumberWithUnit(t *testing.T) {
	t.Parallel()
	units := match.Words("cm", "px", "mm")
	numberWithUnitAndOptSpace := match.Combine(match.Integer(), match.OptSpace(), units)
	numberWithUnit := match.Combine(match.Integer(), units)

	t.Run("base", func(t *testing.T) {
		check(t, numberWithUnit, "4cm", true)
	})

	t.Run("bad unit", func(t *testing.T) {
		check(t, numberWithUnit, "4in", false)
	})

	t.Run("opt space", func(t *testing.T) {
		check(t, numberWithUnitAndOptSpace, "+4 mm", true)
	})

	t.Run("spurious space", func(t *testing.T) {
		check(t, numberWithUnit, "-4 mm", false)
	})

	t.Run("trailing space", func(t *testing.T) {
		check(t, numberWithUnit, "4mm ", false)
	})

	t.Run("missing unit", func(t *testing.T) {
		check(t, numberWithUnit, "4", false)
	})
}

func TestNone(t *testing.T) {
	t.Parallel()
	check(t, match.None(), "", true)
	check(t, match.None(), "some", false)
}

func TestNaN(t *testing.T) {
	t.Parallel()
	check(t, match.Integer(), "NaN", false)
}

func TestNaNRange(t *testing.T) {
	t.Parallel()
	check(t, match.IntegerBetween(1, 3), "NaN", false)
}

func TestUnanchored(t *testing.T) {
	t.Parallel()
	m := match.Combine(match.Integer(), match.Any())
	check(t, m, "10 this should be ignored", true)
}

func TestOverflow(t *testing.T) {
	t.Parallel()
	m := match.IntegerBetween(1, 100000000000000000)
	check(t, m, "10999999999999999999999999999", false)
}

func TestLettersNumbers(t *testing.T) {
	t.Parallel()
	check(t, match.LettersAndNumbers(), "4aF8é", true)
	check(t, match.LettersAndNumbers(), "4aF8-é", false)
}

func TestLetters(t *testing.T) {
	t.Parallel()
	check(t, match.Letters(), "FégtP", true)
	check(t, match.Letters(), "Fé1gtP", false)
}

func TestNumbers(t *testing.T) {
	t.Parallel()
	check(t, match.Numbers(), "156473890", true)
	check(t, match.Numbers(), "1e10", false)
}

func TestRGB(t *testing.T) {
	t.Parallel()
	check(t, RGB, "(255, 239, 0)", true)
}

func TestOrGood(t *testing.T) {
	t.Parallel()
	m := match.Combine(
		match.Or(match.Exact("A"), match.Exact("1")),
		match.Or(match.Exact("B"), match.Exact("2")),
		match.Or(match.Exact("C"), match.Exact("3")),
	)
	check(t, m, "A2C", true)
}

func TestOrBad(t *testing.T) {
	t.Parallel()
	m := match.Combine(
		match.Or(match.Exact("A"), match.Exact("1")),
		match.Or(match.Exact("B"), match.Exact("2")),
		match.Or(match.Exact("C"), match.Exact("3")),
	)
	check(t, m, "AB2", false)
}

func TestASCII(t *testing.T) {
	t.Parallel()
	m := match.ASCIISetFrom('a', 'b', 'c').Step()
	check(t, m, "abc", true)
	check(t, m, "abcd", false)
	check(t, m, "d", false)
}

func TestRunes(t *testing.T) {
	t.Parallel()
	m := match.Runes('A', 'é')
	check(t, m, "AéA", true)
	check(t, m, "b", false)
}

func TestWordsToLower(t *testing.T) {
	t.Parallel()
	m := match.WordsToLower("HelloWorld", "FooBar")
	check(t, m, "helloworld", true)
	check(t, m, "HELLOWORLD", true)
	check(t, m, "HelloWorld", true)
	check(t, m, "foobar", true)
	check(t, m, "FOOBAR", true)
	check(t, m, "FooBar", true)
	check(t, m, "baz", false)
	// Must use ASCII-only lowercasing (reject Kelvin sign U+212A and dotted I U+0130).
	k := match.WordsToLower("ok", "hi")
	check(t, k, "o\u212A", false)
	check(t, k, "h\u0130", false)
	mt := match.WordsToLower("", "alt")
	check(t, mt, "", true)
	check(t, mt, "alt", true)
	check(t, mt, "nope", false)
}

func TestRepeat(t *testing.T) {
	t.Parallel()
	s := match.Combine(
		match.Numbers(),
		match.Letters(),
	)
	s = match.Repeat(2, 4, s)
	check(t, s, "1a1a1a", true)
	check(t, s, "1ab32cd1a", true)
	check(t, s, "1a1a1a1a", true)
	check(t, s, "1a1a", true)
	check(t, s, "1a", false)
	check(t, s, "", false)
	check(t, s, "1a1a1a1a1a", false)
}

func TestFloat(t *testing.T) {
	t.Parallel()
	m := match.Float()
	check(t, m, "+1+e-10", false)
	check(t, m, "1.1.1e10", false)
	check(t, m, "1.1e1.0", false)
	check(t, m, "1e10", true)
	check(t, m, "1.2", true)
	check(t, m, "1", true)
	check(t, m, "1.2e10", true)
	check(t, m, "1.2e-10", true)
	check(t, m, "+1.2E-10", true)
	check(t, m, "+1e-10", true)
}

func TestFloatBetween(t *testing.T) {
	t.Parallel()
	m := match.FloatBetween(1, 100)
	check(t, m, "1e2", true)
	check(t, m, "1e1", true)
	check(t, m, "1.0", true)
	check(t, m, "101", false)
	check(t, m, "-1", false)
	check(t, m, "0", false)
}

func TestNonNegativeFloat(t *testing.T) {
	t.Parallel()
	m := match.NonNegativeFloat()
	check(t, m, "0", true)
	check(t, m, "1", true)
	check(t, m, "1.5", true)
	check(t, m, "1.2e-10", true)
	check(t, m, "+1.2", false)
	check(t, m, "-1.2", false)
	check(t, m, "", false)
	check(t, m, "Ⅻ", false)

	mb := match.NonNegativeFloatBetween(math.SmallestNonzeroFloat64, 100)
	check(t, mb, "0.5", true)
	check(t, mb, "100", true)
	check(t, mb, "0", false)
	check(t, mb, "0.0", false)
	check(t, mb, "+1", false)
	check(t, mb, "-1", false)
	check(t, mb, "100.1", false)
}

func TestRunesNot(t *testing.T) {
	t.Parallel()
	m := match.RunesNot('a', 'é')
	check(t, m, "ábcd", true)
	check(t, m, "bécd", false)
	check(t, m, "bacd", false)
}

func TestEdgeCases(t *testing.T) {
	t.Parallel()
	// Trie containing utf8.RuneError must terminate instead of recursing infinitely.
	w := match.Words("\uFFFD", "ok")
	check(t, w, "ok", true)
	check(t, w, "\uFFFD", true)
	check(t, w, "no", false)

	// Repeat with zero-progress step must terminate immediately.
	r := match.Repeat(0, math.MaxInt32, match.OptSpace())
	check(t, r, "", true)
	check(t, r, "   ", true)

	// Trie falls back to the longest previously matched final word in Combine.
	prefix := match.Combine(match.Words("a", "abc"), match.Exact("b"))
	check(t, prefix, "ab", true)
	check(t, prefix, "abcb", true)
	check(t, prefix, "ac", false)

	longest := match.Combine(match.Words("a", "abc"), match.Exact("d"))
	check(t, longest, "abcd", true)
	check(t, longest, "ad", true)

	emptyWord := match.Combine(match.Words("", "open"), match.Exact("!"))
	check(t, emptyWord, "!", true)
	check(t, emptyWord, "open!", true)
	check(t, emptyWord, "op!", false)
	// Combined with Exact("p!"), falling back to "" doesn't match "op!" either,
	// whereas "o!" falls back to "" with remainder "o!".
	fallbackEmpty := match.Combine(match.Words("", "open"), match.Exact("o!"))
	check(t, fallbackEmpty, "o!", true)
	check(t, fallbackEmpty, "openo!", true)
}

func TestNonNegativeInteger(t *testing.T) {
	t.Parallel()
	m := match.NonNegativeInteger()
	check(t, m, "0", true)
	check(t, m, "42", true)
	check(t, m, "999999999999999999999", true)
	check(t, m, "", false)
	check(t, m, "-1", false)
	check(t, m, "+1", false)
	check(t, m, "1.5", false)
	check(t, m, "abc", false)
	check(t, m, "Ⅻ", false)
}

func TestNonNegativeIntBetween(t *testing.T) {
	t.Parallel()
	m := match.NonNegativeIntBetween(1, 12)
	check(t, m, "1", true)
	check(t, m, "01", true)
	check(t, m, "12", true)
	check(t, m, "0", false)
	check(t, m, "13", false)
	check(t, m, "+1", false)
	check(t, m, "-1", false)
	check(t, m, "", false)
	check(t, m, "Ⅻ", false)
	check(t, m, "99999999999999999999999", false)
}

func TestCombineEager(t *testing.T) {
	t.Parallel()
	numOrPct := match.CombineEager(match.NonNegativeInteger(), match.Exact("%"))
	check(t, numOrPct, "100", true)
	check(t, numOrPct, "100%", true)
	check(t, numOrPct, "100px", false)
	check(t, numOrPct, "100%extra", false)
	check(t, numOrPct, "%", false)
	check(t, numOrPct, "", false)

	date := match.CombineEager(
		match.ASCIISetNumbers().StepBetween(4, 4),
		match.Combine(match.Exact("-"), match.IntegerBetween(1, 12)),
		match.Combine(match.Exact("-"), match.IntegerBetween(1, 31)),
	)
	check(t, date, "2026", true)
	check(t, date, "2026-12", true)
	check(t, date, "2026-12-29", true)
	check(t, date, "2026-", false)
	check(t, date, "2026-13", false)
	check(t, date, "2026-12-32", false)
	check(t, date, "2026/12/29", false)
	check(t, date, "2026-12-29-extra", false)

	// Stops immediately when an initial step succeeds and leaves empty remainder.
	optFirst := match.CombineEager(match.OptSpace(), match.Exact("a"))
	check(t, optFirst, "", true)
	check(t, optFirst, "   ", true)
	check(t, optFirst, "  a", true)
	check(t, optFirst, "  b", false)
}
