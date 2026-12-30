package policies

import (
	"strings"
	"testing"

	"github.com/empijei/tst"
)

func TestMatchWXDescriptor(t *testing.T) {
	a := tst.Go(t)

	a.Is(true, matchWidthOrDensityDescriptor("10w"))
	a.Is(true, matchWidthOrDensityDescriptor("10x"))
	a.Is(true, matchWidthOrDensityDescriptor("10.2x"))

	a.Is(false, matchWidthOrDensityDescriptor("10.2w"))
	a.Is(false, matchWidthOrDensityDescriptor("-10.2x"))
	a.Is(false, matchWidthOrDensityDescriptor("-1w"))
	a.Is(false, matchWidthOrDensityDescriptor("+1w"))
	a.Is(false, matchWidthOrDensityDescriptor("+1x"))
	a.Is(false, matchWidthOrDensityDescriptor("0x"))
	a.Is(false, matchWidthOrDensityDescriptor("10r"))
}

func TestURIsValid(t *testing.T) {
	a := tst.Go(t)
	u := NewURIs()

	a.Is(true, u.valid("https://example.com/path"))
	a.Is(true, u.valid("/relative/path"))
	a.Is(true, u.valid("#fragment"))
	a.Is(true, u.validForType("mailto:user@example.com", uriExternal))
	a.Is(false, u.validForType("mailto:user@example.com", uriImageResource))
	a.Is(true, u.validForType("data:image/png;base64,iVBORw0KGgo=", uriImageResource))
	a.Is(false, u.validForType("data:image/png;base64,iVBORw0KGgo=", uriExternal))

	// data: URIs require ;base64, and valid non-empty base64 payload.
	a.Is(false, u.valid("data:image/png;notbase64,AAAA"))
	a.Is(false, u.valid("data:image/png,rawdata"))
	a.Is(false, u.valid("data:image/png;base64"))
	a.Is(false, u.valid("data:image/png;base64,"))
	a.Is(false, u.valid("data:image/png;base64,not!valid!base64"))

	// iframe.srcdoc is blocked and xlink:href is validated.
	v, ok := u.Validator("iframe", "srcdoc")
	a.Is(true, ok)
	a.Is(false, v("<b>hi</b>"))

	v, ok = u.Validator("a", "xlink:href")
	a.Is(true, ok)
	a.Is(true, v("https://example.com"))
	a.Is(false, v("javascript:void(0)"))

	// Protocol-relative URLs must be rejected even when BlockRelative is false.
	a.Is(false, u.valid("//example.com/path"))
	a.Is(false, u.valid("///example.com/path"))
	a.Is(false, u.valid("//example.com"))

	// Leading/trailing whitespace must be rejected.
	a.Is(false, u.valid(" https://example.com"))
	a.Is(false, u.valid("https://example.com "))
	a.Is(false, u.valid("\thttps://example.com"))
	a.Is(false, u.valid(" data:image/png;base64,iVBORw0KGgo="))
	a.Is(false, u.valid("data:image/png;base64,iVBORw0KGgo= "))

	// Disallowed schemes.
	a.Is(false, u.valid("http://example.com"))
	a.Is(false, u.valid("javascript:void(0)"))
	a.Is(false, u.valid("data:image/svg+xml,<svg/>"))

	// Authority-less / opaque https URLs and embedded userinfo credentials must be rejected.
	a.Is(false, u.valid("https:"))
	a.Is(false, u.valid("https://"))
	a.Is(false, u.valid("https:///"))
	a.Is(false, u.valid("https://:443"))
	a.Is(false, u.valid("https:evil.com"))
	a.Is(false, u.valid("https://trusted.example@evil.example/"))
	a.Is(false, u.valid("https://user:pass@example.com/"))

	// data: URIs must reject query and fragment components (including trailing bare "?").
	a.Is(false, u.valid("data:image/png;base64,iVBORw0KGgo=?extra"))
	a.Is(false, u.valid("data:image/png;base64,iVBORw0KGgo=?"))
	a.Is(false, u.valid("data:image/png;base64,iVBORw0KGgo=#frag"))

	// Extended URI-bearing attributes are governed.
	for _, tc := range []struct{ tag, attr string }{
		{"meta", "content"},
		{"param", "value"},
		{"img", "dynsrc"},
		{"img", "lowsrc"},
		{"div", "xml:base"},
	} {
		fn, ok := u.Validator(tc.tag, tc.attr)
		a.Is(true, ok)
		a.Is(false, fn("https://example.com"))
	}
	for _, tc := range []struct{ tag, attr string }{
		{"portal", "src"},
		{"fencedframe", "src"},
		{"model", "src"},
		{"a", "attributionsrc"},
		{"area", "attributionsrc"},
		{"img", "attributionsrc"},
		{"script", "attributionsrc"},
	} {
		fn, ok := u.Validator(tc.tag, tc.attr)
		a.Is(true, ok)
		a.Is(true, fn("https://example.com"))
		a.Is(false, fn("javascript:void(0)"))
		a.Is(false, fn("https://good.example https://evil.example"))
	}

	// Typed-nil *URIs must fail closed without panicking.
	var nilURIs *URIs
	fn, ok := nilURIs.Validator("a", "href")
	a.Is(true, ok)
	a.Is(false, fn("https://example.com"))
	a.Is(false, nilURIs.validSet("https://example.com/a.png 1x"))
	a.Be(nilURIs.Clone() == nil)
	a.Be(nilURIs.CloneURIs() == nil)

	// Clone must deep-copy AllowSchemes and BlockRelative independently.
	orig := NewURIs()
	cloned := orig.Clone()
	cloned.BlockRelative = true
	cloned.AllowSchemes["http"] = nil
	a.Is(false, orig.BlockRelative)
	_, origHasHTTP := orig.AllowSchemes["http"]
	a.Is(false, origHasHTTP)
	a.Is(true, cloned.valid("http://example.com"))
	a.Is(false, orig.valid("http://example.com"))

	u.BlockRelative = true
	a.Is(false, u.valid("/relative/path"))
	a.Is(false, u.valid("//example.com/path"))
	a.Is(true, u.valid("https://example.com/path"))
}

func TestURIsValidSet(t *testing.T) {
	a := tst.Go(t)
	u := NewURIs()

	a.Is(true, u.validSet("https://example.com/a.png 1x, https://example.com/b.png 2x"))
	a.Is(true, u.validSet("https://example.com/a.png, https://example.com/b.png"))
	a.Is(true, u.validSet("data:image/png;base64,iVBORw0KGgo= 1x, https://example.com/b.png 2x"))
	a.Is(true, u.validSet("https://example.com/a.png 100w"))

	a.Is(false, u.validSet(""))
	a.Is(false, u.validSet(",https://example.com/a.png"))
	a.Is(false, u.validSet("https://example.com/a.png,"))
	a.Is(false, u.validSet("https://example.com/a.png 0w"))
	a.Is(false, u.validSet("https://example.com/a.png 0x"))
	a.Is(false, u.validSet("https://example.com/a.png +1w"))
	a.Is(false, u.validSet("https://example.com/a.png 1x\u00a0, https://example.com/b.png"))
	a.Is(false, u.validSet("https://example.com/a.png 1x, javascript:void(0) 2x"))
	a.Is(false, u.validSet("//example.com/a.png 1x"))
}

func TestURIsExplainURI(t *testing.T) {
	a := tst.Go(t)
	u := NewURIs()

	cases := []struct {
		tag, attr, val string
		wantSubstr     string
	}{
		{"a", "href", "javascript:alert(1)", `scheme "javascript" is not allowed`},
		{"a", "href", "//example.com/x", "protocol-relative"},
		{"a", "href", "https://user:pass@example.com/", "userinfo credentials"},
		{"a", "href", "https://:443", "missing hostname"},
		{"a", "href", "https:evil.com", "must include authority"},
		{"a", "href", "data:image/png;base64,iVBORw0KGgo=", "only allowed on image attributes"},
		{"img", "src", "data:image/svg+xml,<svg/>", "unsupported data: URI media type"},
		{"img", "src", "data:image/png;base64,iVBORw0KGgo=?", "query and fragment components are not allowed"},
		{"img", "src", "data:image/png;base64,not!valid!", "invalid base64"},
		{"img", "srcset", "https://example.com/a.png 0x", "invalid srcset descriptor"},
		{"iframe", "srcdoc", "<b>x</b>", "always blocked"},
		{"div", "xml:base", "https://example.com", "xml:base attribute is always blocked"},
	}
	for _, tc := range cases {
		applies, ok, reason := u.ExplainURI(tc.tag, tc.attr, tc.val)
		a.Is(true, applies)
		a.Is(false, ok)
		a.Be(strings.Contains(reason, tc.wantSubstr))
	}
}

func TestURIsFastPathMatchesSlowPath(t *testing.T) {
	t.Parallel()
	samples := []string{
		"", "#", "#a", "#a?b=1&c=2", "#a'b(c)d!e$f*g+h,i;j=k:l@m/n",
		"/", "/a", "/a/b-c_d.e~f", "//example.com", "///example.com", "/\\evil.com",
		"LICENSE.txt", "js/jquery-3.5.1.min.js", "./a/b", "../a/b", "a/b:c", "a:b", ":foo",
		"http://example.com", "http://example.com/path?a=1#b", "HTTP://example.com",
		"javascript:alert(1)", "JAVASCRIPT:alert(1)", "ftp://example.com/file", "vbscript:msgbox(1)",
		"mailto:user@example.com", "data:image/png;base64,iVBORw0KGgo=", "data:image/png;base64,iVBORw0KGgo=?",
		"https://", "https://example.com", "https://example.com:", "https://example.com:443/a?b=1#c",
		"https://example.com#", "https://example.com?", "https://example.com/?a=1&b=2#frag",
		"https://example.com/a'b!c$d&e(f)g*h+i,j;k=l:m@n",
		"https://user@example.com/", "https://:443", "https:evil.com",
		"https://example.com/foo bar", "https://example.com/%20", "https://[::1]/a",
	}
	for _, allowHTTP := range []bool{false, true} {
		for _, blockRel := range []bool{false, true} {
			u := NewURIs()
			u.BlockRelative = blockRel
			if allowHTTP {
				u.AllowSchemes["http"] = nil
			}
			for _, s := range samples {
				for _, kind := range []uriType{uriExternal, uriImageResource} {
					fast := u.validForType(s, kind)
					slow, _ := u.explainForType(s, kind)
					if fast != slow {
						t.Errorf("allowHTTP=%v BlockRelative=%v kind=%v url=%q: fast=%v != slow=%v", allowHTTP, blockRel, kind, s, fast, slow)
					}
				}
			}
		}
	}
}
