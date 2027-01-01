package attr_test

import (
	"testing"

	"github.com/empijei/go-html-sanitizer/match"
	"github.com/empijei/go-html-sanitizer/match/attr"
)

func TestMatch(t *testing.T) {
	t.Parallel()
	check := func(t *testing.T, want bool, m match.Matcher, in string) {
		t.Helper()
		if m(in) == want {
			return
		}
		t.Errorf("%q: got %v want %v", in, !want, want)
	}
	t.Run("dir", func(t *testing.T) {
		check(t, true, attr.Dir, "ltr")
		check(t, true, attr.Dir, "rtl")
		check(t, true, attr.Dir, "auto")
		check(t, true, attr.Dir, "AUTO")
		check(t, false, attr.Dir, "")
		check(t, false, attr.Dir, "foo")
	})
	t.Run("lang", func(t *testing.T) {
		check(t, false, attr.Lang, "e")
		check(t, true, attr.Lang, "en")
		check(t, true, attr.Lang, "en-US")
		check(t, true, attr.Lang, "es-419")
		check(t, true, attr.Lang, "zh-Hans-CN")
		check(t, true, attr.Lang, "en-x-123")
		check(t, false, attr.Lang, "--")
		check(t, false, attr.Lang, "-en")
		check(t, false, attr.Lang, "en-")
		check(t, false, attr.Lang, "en--US")
		check(t, false, attr.Lang, "123")
		check(t, false, attr.Lang, "this-language-code-is-way-too-long-to-match")
	})
	t.Run("freetext", func(t *testing.T) {
		check(t, true, attr.FreeText, "Hello World")
		check(t, true, attr.FreeText, "foo & bar")
		check(t, true, attr.FreeText, `"quote"`)
		check(t, true, attr.FreeText, "Alice's dog")
		check(t, false, attr.FreeText, "<script>")
		check(t, false, attr.FreeText, "a>b")
		check(t, false, attr.FreeText, "hello\u202eworld")
		check(t, false, attr.FreeText, "hello\x00world")
	})
	t.Run("safe-rune", func(t *testing.T) {
		for _, r := range []rune{'\'', '"', '&', '<', '>', 0x00, 0x7f, '\u202e'} {
			if attr.SafeRune(r) {
				t.Errorf("SafeRune(%q): got true want false", r)
			}
		}
		if !attr.SafeRune('a') {
			t.Errorf("SafeRune('a'): got false want true")
		}
	})
	t.Run("name", func(t *testing.T) {
		check(t, true, attr.Name, "my-element-123")
		check(t, true, attr.Name, "uc_my_element")
		check(t, false, attr.Name, "my element")
		check(t, false, attr.Name, "foo&bar")
	})
	t.Run("coords", func(t *testing.T) {
		check(t, true, attr.Coords, "1")
		check(t, true, attr.Coords, "10,2")
		check(t, true, attr.Coords, "2,30,4")
		check(t, false, attr.Coords, "2,30,4,")
		check(t, false, attr.Coords, ",2,30,4,")
		check(t, false, attr.Coords, ",")
	})
	t.Run("space-separated-tokens", func(t *testing.T) {
		check(t, true, attr.SpaceSeparatedTokens, "foo bar baz-123 uc_h1")
		check(t, false, attr.SpaceSeparatedTokens, "foo & bar")
	})
	t.Run("rel", func(t *testing.T) {
		check(t, true, attr.Rel, "nofollow")
		check(t, true, attr.Rel, "noopener noreferrer")
		check(t, true, attr.Rel, "alternate  author")
		check(t, true, attr.Rel, "privacy-policy terms-of-service")
		check(t, false, attr.Rel, "foo")
		check(t, false, attr.Rel, "nofollow foo")
		check(t, false, attr.Rel, "opener")
		check(t, false, attr.Rel, "noopener opener")
		// Active <link>-only relationship tokens must not be accepted by attr.Rel.
		for _, tok := range []string{
			"stylesheet", "preload", "modulepreload", "prefetch",
			"preconnect", "prerender", "manifest", "icon", "canonical", "pingback",
		} {
			check(t, false, attr.Rel, tok)
		}
	})
	t.Run("shapes", func(t *testing.T) {
		check(t, true, attr.Shapes, "rect")
		check(t, true, attr.Shapes, "circle")
		check(t, true, attr.Shapes, "poly")
		check(t, true, attr.Shapes, "default")
		check(t, false, attr.Shapes, "square")
	})
	t.Run("id", func(t *testing.T) {
		check(t, true, attr.ID, "main-content")
		check(t, false, attr.ID, "main content")
		check(t, false, attr.ID, "foo<bar")
		check(t, false, attr.ID, "foo\x00bar")
		check(t, false, attr.ID, "foo\u202ebar")
	})
	t.Run("usemap", func(t *testing.T) {
		check(t, true, attr.UseMap, "#my-map")
		check(t, false, attr.UseMap, "my-map")
		check(t, false, attr.UseMap, "#my map")
		check(t, false, attr.UseMap, "#my\u202emap")
	})
	t.Run("time-iso8601", func(t *testing.T) {
		check(t, true, attr.TimeISO8601, "2023-10-27")
		check(t, true, attr.TimeISO8601, "2023-10-27T10:30:00Z")
		check(t, true, attr.TimeISO8601, "2023-10-27T10:30:00.123+02:00")
		check(t, false, attr.TimeISO8601, "2023/10/27")
		check(t, false, attr.TimeISO8601, "10:30:00")
		check(t, false, attr.TimeISO8601, "2023-+10-+27")
		check(t, false, attr.TimeISO8601, "2023-10-27T10:30:00.ⅫZ")
	})
	t.Run("open", func(t *testing.T) {
		check(t, true, attr.Open, "open")
		check(t, true, attr.Open, "")
		check(t, false, attr.Open, "closed")
	})

	t.Run("number or percent", func(t *testing.T) {
		check(t, true, attr.NumberOrPercent, "0")
		check(t, true, attr.NumberOrPercent, "100")
		check(t, true, attr.NumberOrPercent, "100%")
		check(t, true, attr.NumberOrPercent, "999999999")
		check(t, false, attr.NumberOrPercent, "%")
		check(t, false, attr.NumberOrPercent, "-10")
		check(t, false, attr.NumberOrPercent, "+10")
	})

	t.Run("list type", func(t *testing.T) {
		check(t, true, attr.ListType, "circle")
		check(t, true, attr.ListType, "disc")
		check(t, true, attr.ListType, "A")
		check(t, true, attr.ListType, "1")
		check(t, false, attr.ListType, "foo")
	})

	t.Run("img align", func(t *testing.T) {
		check(t, true, attr.ImgAlign, "left")
		check(t, true, attr.ImgAlign, "middle")
		check(t, true, attr.ImgAlign, "absbottom")
		check(t, false, attr.ImgAlign, "foo")
	})

	t.Run("cell align", func(t *testing.T) {
		check(t, true, attr.CellAlign, "center")
		check(t, true, attr.CellAlign, "justify")
		check(t, true, attr.CellAlign, "char")
		check(t, false, attr.CellAlign, "foo")
	})

	t.Run("cell vertical align", func(t *testing.T) {
		check(t, true, attr.CellVerticalAlign, "baseline")
		check(t, true, attr.CellVerticalAlign, "top")
		check(t, false, attr.CellVerticalAlign, "foo")
	})

	t.Run("th scope", func(t *testing.T) {
		check(t, true, attr.THScope, "row")
		check(t, true, attr.THScope, "colgroup")
		check(t, false, attr.THScope, "foo")
	})

	t.Run("nowrap", func(t *testing.T) {
		check(t, true, attr.NoWrap, "nowrap")
		check(t, true, attr.NoWrap, "")
		check(t, false, attr.NoWrap, "wrap")
	})
}
