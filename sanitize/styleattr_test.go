package sanitize

import (
	"slices"
	"strings"
	"testing"

	"github.com/empijei/go-html-sanitizer/internal/testutil"
)

func TestTokenizeStyleAttr(t *testing.T) {
	t.Parallel()
	t.Run("simple", func(t *testing.T) {
		in := "color: white ; position :absolute !important; font-family: sans-serif !important "
		want := []StyleToken{
			{Property: "color", Expression: "white"},
			{Property: "position", Expression: "absolute", Important: true},
			{Property: "font-family", Expression: "sans-serif", Important: true},
		}
		got := slices.Collect(tokenizeStyleAttr(in))
		testutil.Equal(t, want, got)
	})
	t.Run("complex", func(t *testing.T) {
		in := ` font-FamIly : "Fira Code",
monospace ;position :absolute;
	color:    #fff !important; property with space: true; property-without-value:; prop: value is weird and ! has bangs`
		want := []StyleToken{
			{Property: "font-family", Expression: `"Fira Code",
monospace`},
			{Property: "position", Expression: "absolute"},
			{Property: "color", Expression: "#fff", Important: true},
		}
		got := slices.Collect(tokenizeStyleAttr(in))
		testutil.Equal(t, want, got)
	})
	t.Run("hardening discards unexpected syntax without recovery", func(t *testing.T) {
		// Cleanly delimited invalid declaration 'x;' is skipped; valid declaration is kept;
		// @-rule immediately aborts parsing so nothing after it is parsed.
		in := `x; color: red !IMPORTANT; @unsupported { splines: reticulating } font-size: 12px`
		want := []StyleToken{
			{Property: "color", Expression: "red", Important: true},
		}
		testutil.Equal(t, want, slices.Collect(tokenizeStyleAttr(in)))

		// Comments, backslash escapes, braces, and control chars abort immediately.
		testutil.Equal(t, []StyleToken(nil), slices.Collect(tokenizeStyleAttr(`/* leading */ color: red`)))
		testutil.Equal(t, []StyleToken(nil), slices.Collect(tokenizeStyleAttr(`background: u/**/rl(https://example.com)`)))
		testutil.Equal(t, []StyleToken(nil), slices.Collect(tokenizeStyleAttr(`font-size: 12px !/**/important`)))
		testutil.Equal(t, []StyleToken(nil), slices.Collect(tokenizeStyleAttr(`background: \75 rl(x); color: red`)))
		testutil.Equal(t, []StyleToken(nil), slices.Collect(tokenizeStyleAttr(`color: red*/; font-size: 12px`)))
		testutil.Equal(t, []StyleToken(nil), slices.Collect(tokenizeStyleAttr(`{ color: red }; font-size: 12px`)))
		testutil.Equal(t, []StyleToken(nil), slices.Collect(tokenizeStyleAttr("color: red\x00; font-size: 12px")))
		testutil.Equal(t, []StyleToken{{Property: "color", Expression: "red"}}, slices.Collect(tokenizeStyleAttr(`color: red; margin: 1px /* unclosed`)))
	})
	t.Run("unsafe expressions blocked by Style even with name-only filter", func(t *testing.T) {
		p := (&PolicyBuilder{
			Allow: Filter{
				"span": NoAttributes,
			},
			Style: func(_ TagName, tok StyleToken) bool {
				return tok.Property == "color" || tok.Property == "background" || tok.Property == "behavior"
			},
		}).MustBuild()
		testutil.Equal(t, `<span>x</span>`, p.SanitizeString(`<span style="color: url(https://example.com/a)">x</span>`))
		testutil.Equal(t, `<span>x</span>`, p.SanitizeString(`<span style="color: expression(1)">x</span>`))
		testutil.Equal(t, `<span>x</span>`, p.SanitizeString(`<span style="background: image-set(x)">x</span>`))
		testutil.Equal(t, `<span>x</span>`, p.SanitizeString(`<span style="background: image(x)">x</span>`))
		testutil.Equal(t, `<span>x</span>`, p.SanitizeString(`<span style="background: src('https://example.com/a')">x</span>`))
		testutil.Equal(t, `<span>x</span>`, p.SanitizeString(`<span style="background: -moz-element(#secret)">x</span>`))
		testutil.Equal(t, `<span>x</span>`, p.SanitizeString(`<span style="background: element(#secret)">x</span>`))
		testutil.Equal(t, `<span>x</span>`, p.SanitizeString(`<span style="color: attr(data-secret)">x</span>`))
		testutil.Equal(t, `<span>x</span>`, p.SanitizeString(`<span style="behavior: x">x</span>`))
		testutil.Equal(t, `<span style="color: red">x</span>`, p.SanitizeString(`<span style="color: red">x</span>`))

		// Legacy dangerous properties must also be blocked even if accepted by filter.
		pLegacy := (&PolicyBuilder{
			Allow: Filter{"span": NoAttributes},
			Style: func(_ TagName, _ StyleToken) bool { return true },
		}).MustBuild()
		testutil.Equal(t, `<span>x</span>`, pLegacy.SanitizeString(`<span style="-ms-behavior: x; binding: y; -o-link: z; -o-link-source: w">x</span>`))
	})

	t.Run("malformed parens, brackets, and quotes abort without smuggling", func(t *testing.T) {
		testutil.Equal(t, []StyleToken(nil), slices.Collect(tokenizeStyleAttr(`background: foo(bar; color: red); font-size: 12px`)))
		testutil.Equal(t, []StyleToken(nil), slices.Collect(tokenizeStyleAttr(`background: foo(bar! color: red); font-size: 12px`)))
		testutil.Equal(t, []StyleToken(nil), slices.Collect(tokenizeStyleAttr(`font-family: "a; color: red"; font-size: 12px`)))
		testutil.Equal(t, []StyleToken(nil), slices.Collect(tokenizeStyleAttr(`font-family: "a!important"; font-size: 12px`)))
		testutil.Equal(t, []StyleToken(nil), slices.Collect(tokenizeStyleAttr("font-family: \"a\nb\"; font-size: 12px")))
		// Interleaved/mismatched nesting order must be rejected.
		testutil.Equal(t, []StyleToken(nil), slices.Collect(tokenizeStyleAttr(`grid-template-columns: ([)]; color: red`)))
		testutil.Equal(t, []StyleToken(nil), slices.Collect(tokenizeStyleAttr(`grid-template-columns: [(]); color: red`)))
		// Excessively deep nesting must be rejected.
		deep := "width: " + strings.Repeat("(", maxCSSNestingDepth+1) + "1px" + strings.Repeat(")", maxCSSNestingDepth+1)
		testutil.Equal(t, []StyleToken(nil), slices.Collect(tokenizeStyleAttr(deep)))
	})

	t.Run("square bracket blocks are balanced and fail closed on malformed syntax", func(t *testing.T) {
		got := slices.Collect(tokenizeStyleAttr(`grid-template-columns: [main-start] 1fr [main-end]; color: red`))
		want := []StyleToken{
			{Property: "grid-template-columns", Expression: "[main-start] 1fr [main-end]"},
			{Property: "color", Expression: "red"},
		}
		testutil.Equal(t, want, got)

		// Unclosed '[' or ';'/'!' inside '[...]' or unmatched ']' aborts immediately.
		testutil.Equal(t, []StyleToken(nil), slices.Collect(tokenizeStyleAttr(`grid-template-columns: [a; color: red`)))
		testutil.Equal(t, []StyleToken(nil), slices.Collect(tokenizeStyleAttr(`grid-template-columns: [a; color: red]; font-size: 12px`)))
		testutil.Equal(t, []StyleToken(nil), slices.Collect(tokenizeStyleAttr(`grid-template-columns: [a!important]; font-size: 12px`)))
		testutil.Equal(t, []StyleToken(nil), slices.Collect(tokenizeStyleAttr(`grid-template-columns: a]; font-size: 12px`)))
		testutil.Equal(t, []StyleToken(nil), slices.Collect(tokenizeStyleAttr(`grid-template-columns: [a`)))
	})
}

func FuzzTokenizeStyleAttr(f *testing.F) {
	f.Add(` font-FamIly : "Fira Code",
monospace ;position :absolute;
	color:    #fff !important; property with space: true; property-without-value:; prop: value is weird and ! has bangs`)
	f.Add("color: white ; position :absolute !important; font-family: sans-serif !important")
	f.Fuzz(func(t *testing.T, in string) {
		got := slices.Collect(tokenizeStyleAttr(in))
		t.Logf("Input: %q", in)
		t.Logf("Got: %v", got)
		for _, tok := range got {
			if strings.Contains(tok.Property, ":") {
				t.Errorf("property contains ':': %q", tok.Property)
			}
			if trimmed := strings.Trim(tok.Property, cssSpace); trimmed != tok.Property {
				t.Errorf("failed to trim property: %q %q", tok.Property, trimmed)
			}
			if trimmed := strings.Trim(tok.Expression, cssSpace); trimmed != tok.Expression {
				t.Errorf("failed to trim value: %q %q", tok.Expression, trimmed)
			}
			if strings.Contains(tok.Expression, "!") {
				t.Errorf("value contains '!': %q", tok.Expression)
			}
			if strings.Contains(tok.Expression, ";") {
				t.Errorf("value contains ';': %q", tok.Expression)
			}
			if strings.ContainsAny(tok.Expression, `\{}@`+"\x00") ||
				strings.Contains(tok.Expression, "/*") ||
				strings.Contains(tok.Expression, "*/") {
				t.Errorf("value contains disallowed CSS syntax: %q", tok.Expression)
			}
		}
	})
}

func FuzzStyleRoundTrip(f *testing.F) {
	f.Add(` font-FamIly : "Fira Code",
monospace ;position :absolute;
	color:    #fff !important; property with space: true; property-without-value:; prop: value is weird and ! has bangs`)
	f.Add("color: white ; position :absolute !important; font-family: sans-serif !important")
	f.Fuzz(func(t *testing.T, in string) {
		got1 := slices.Collect(tokenizeStyleAttr(in))
		ser1 := serializeStyle(slices.Values(got1))
		got2 := slices.Collect(tokenizeStyleAttr(ser1))
		ser2 := serializeStyle(slices.Values(got2))
		if ser1 != ser2 {
			t.Errorf("failed roundtrip for %q:\n1)%q\n2)%q", in, ser1, ser2)
		}
	})
}
