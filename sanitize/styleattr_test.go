package sanitize

import (
	"slices"
	"strings"
	"testing"

	"github.com/empijei/tst"
)

func TestTokenizeStyleAttr(t *testing.T) {
	tst.Go(t)
	t.Run("simple", func(t *testing.T) {
		in := "color: white ; position :absolute !important; font-family: sans-serif !important "
		want := []StyleToken{
			{Property: "color", Expression: "white"},
			{Property: "position", Expression: "absolute", Important: true},
			{Property: "font-family", Expression: "sans-serif", Important: true},
		}
		got := slices.Collect(tokenizeStyleAttr(in))
		tst.Is(want, got, t)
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
		tst.Is(want, got, t)
	})
	t.Run("hardening", func(t *testing.T) {
		// Comments, case-insensitive !IMPORTANT, @-rule recovery, semicolon recovery.
		in := `/* leading */ x; color: red !IMPORTANT; @unsupported { splines: reticulating } font-size: 12px !/**/important; background: \75 rl(x); margin: 1px /* unclosed`
		want := []StyleToken{
			{Property: "color", Expression: "red", Important: true},
			{Property: "font-size", Expression: "12px", Important: true},
		}
		got := slices.Collect(tokenizeStyleAttr(in))
		tst.Is(want, got, t)
	})
	t.Run("comment separates tokens", func(t *testing.T) {
		got := slices.Collect(tokenizeStyleAttr(`background: u/**/rl(https://example.com)`))
		want := []StyleToken{
			{Property: "background", Expression: "u rl(https://example.com)"},
		}
		tst.Is(want, got, t)
	})
	t.Run("unsafe expressions blocked by StyleAttribute even with name-only filter", func(t *testing.T) {
		p := &Policy{
			Allow: Filter{
				"span":  nil,
				AllTags: {"style": nil},
			},
			ModifyAttributes: Modifier{
				AllTags: {
					StyleAttribute(func(_ TagName, tok StyleToken) bool {
						return tok.Property == "color" || tok.Property == "background" || tok.Property == "behavior"
					}),
				},
			},
		}
		tst.Is(`<span>x</span>`, p.SanitizeString(`<span style="color: url(https://example.com/a)">x</span>`), t)
		tst.Is(`<span>x</span>`, p.SanitizeString(`<span style="color: expression(1)">x</span>`), t)
		tst.Is(`<span>x</span>`, p.SanitizeString(`<span style="background: image-set(x)">x</span>`), t)
		tst.Is(`<span>x</span>`, p.SanitizeString(`<span style="background: image(x)">x</span>`), t)
		tst.Is(`<span>x</span>`, p.SanitizeString(`<span style="background: src('https://example.com/a')">x</span>`), t)
		tst.Is(`<span>x</span>`, p.SanitizeString(`<span style="background: -moz-element(#secret)">x</span>`), t)
		tst.Is(`<span>x</span>`, p.SanitizeString(`<span style="background: element(#secret)">x</span>`), t)
		tst.Is(`<span>x</span>`, p.SanitizeString(`<span style="color: attr(data-secret)">x</span>`), t)
		tst.Is(`<span>x</span>`, p.SanitizeString(`<span style="behavior: x">x</span>`), t)
		tst.Is(`<span style="color: red">x</span>`, p.SanitizeString(`<span style="color: red">x</span>`), t)

		// Legacy dangerous properties must also be blocked even if accepted by filter.
		pLegacy := &Policy{
			Allow: Filter{"span": nil},
			Style: func(_ TagName, _ StyleToken) bool { return true },
		}
		tst.Is(`<span>x</span>`, pLegacy.SanitizeString(`<span style="-ms-behavior: x; binding: y; -o-link: z; -o-link-source: w">x</span>`), t)
	})

	t.Run("malformed parens and quotes recover without smuggling inner declarations", func(t *testing.T) {
		got := slices.Collect(tokenizeStyleAttr(`background: foo(bar; color: red); font-size: 12px`))
		want := []StyleToken{
			{Property: "font-size", Expression: "12px"},
		}
		tst.Is(want, got, t)

		got = slices.Collect(tokenizeStyleAttr(`background: foo(bar! color: red); font-size: 12px`))
		tst.Is(want, got, t)

		got = slices.Collect(tokenizeStyleAttr(`font-family: "a; color: red"; font-size: 12px`))
		tst.Is(want, got, t)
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
			if trimmed := strings.TrimSpace(tok.Property); trimmed != tok.Property {
				t.Errorf("failed to trim property: %q %q", tok.Property, trimmed)
			}
			if trimmed := strings.TrimSpace(tok.Expression); trimmed != tok.Expression {
				t.Errorf("failed to trim value: %q %q", tok.Expression, trimmed)
			}
			if strings.Contains(tok.Expression, "!") {
				t.Errorf("value contains '!': %q", tok.Expression)
			}
			if strings.Contains(tok.Expression, ";") {
				t.Errorf("value contains ';': %q", tok.Expression)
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
