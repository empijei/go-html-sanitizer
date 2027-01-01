package policies

import (
	"strings"
	"testing"

	"github.com/empijei/go-html-sanitizer/internal/testutil"
	"github.com/empijei/go-html-sanitizer/internal/uriattrs"
)

func TestMatchWXDescriptor(t *testing.T) {
	testutil.Equal(t, true, matchWidthOrDensityDescriptor("10w"))
	testutil.Equal(t, true, matchWidthOrDensityDescriptor("10x"))
	testutil.Equal(t, true, matchWidthOrDensityDescriptor("10.2x"))

	testutil.Equal(t, false, matchWidthOrDensityDescriptor("10.2w"))
	testutil.Equal(t, false, matchWidthOrDensityDescriptor("-10.2x"))
	testutil.Equal(t, false, matchWidthOrDensityDescriptor("-1w"))
	testutil.Equal(t, false, matchWidthOrDensityDescriptor("+1w"))
	testutil.Equal(t, false, matchWidthOrDensityDescriptor("+1x"))
	testutil.Equal(t, false, matchWidthOrDensityDescriptor("0x"))
	testutil.Equal(t, false, matchWidthOrDensityDescriptor("10r"))
}

func TestURIsValid(t *testing.T) {
	u := NewURIs()

	testutil.Equal(t, true, u.valid("https://example.com/path"))
	testutil.Equal(t, true, u.valid("HTTPS://example.com/path"))
	testutil.Equal(t, true, u.valid("https://en.wikipedia.org/wiki/Café"))
	testutil.Equal(t, true, u.valid("/wiki/München"))
	testutil.Equal(t, true, u.valid("https://example.com/search?q=café#sección"))
	testutil.Equal(t, true, u.valid("/relative/path"))
	testutil.Equal(t, true, u.valid("#fragment"))
	testutil.Equal(t, true, u.valid("#sección"))
	testutil.Equal(t, true, u.validForType("mailto:user@example.com", uriattrs.External))
	testutil.Equal(t, true, u.validForType("MAILTO:user@example.com", uriattrs.External))
	testutil.Equal(t, false, u.validForType("mailto:user@example.com", uriattrs.ImageResource))
	testutil.Equal(t, true, u.validForType("data:image/png;base64,iVBORw0KGgo=", uriattrs.ImageResource))
	testutil.Equal(t, true, u.validForType("DATA:image/png;base64,iVBORw0KGgo=", uriattrs.ImageResource))
	testutil.Equal(t, false, u.validForType("data:image/png;base64,iVBORw0KGgo=", uriattrs.External))

	// Invalid UTF-8, non-ASCII whitespace, C1 controls, and BiDi controls must be rejected.
	testutil.Equal(t, false, u.valid("https://example.com/\xff"))
	testutil.Equal(t, false, u.valid("https://example.com/a\u00a0b"))
	testutil.Equal(t, false, u.valid("https://example.com/a\u0085b"))
	testutil.Equal(t, false, u.valid("https://example.com/a\u202eb"))
	testutil.Equal(t, false, u.valid("https://example.com/a\u200db"))
	testutil.Equal(t, false, u.valid("https://example.com/?q=\u202e"))
	testutil.Equal(t, false, u.valid("#\u202e"))
	testutil.Equal(t, false, u.valid("HTTPS://example.com/a b"))

	// data: URIs require ;base64, and valid non-empty base64 payload.
	testutil.Equal(t, false, u.valid("data:image/png;notbase64,AAAA"))
	testutil.Equal(t, false, u.valid("data:image/png,rawdata"))
	testutil.Equal(t, false, u.valid("data:image/png;base64"))
	testutil.Equal(t, false, u.valid("data:image/png;base64,"))
	testutil.Equal(t, false, u.valid("data:image/png;base64,not!valid!base64"))

	// iframe.srcdoc is blocked and xlink:href is validated.
	applies, ok := u.ValidateURI("iframe", "srcdoc", "<b>hi</b>")
	testutil.Equal(t, true, applies)
	testutil.Equal(t, false, ok)

	applies, ok = u.ValidateURI("a", "xlink:href", "https://example.com")
	testutil.Equal(t, true, applies)
	testutil.Equal(t, true, ok)
	applies, ok = u.ValidateURI("a", "xlink:href", "javascript:void(0)")
	testutil.Equal(t, true, applies)
	testutil.Equal(t, false, ok)

	// Protocol-relative URLs must be rejected even when BlockRelative is false.
	testutil.Equal(t, false, u.valid("//example.com/path"))
	testutil.Equal(t, false, u.valid("///example.com/path"))
	testutil.Equal(t, false, u.valid("//example.com"))

	// Leading/trailing whitespace must be rejected.
	testutil.Equal(t, false, u.valid(" https://example.com"))
	testutil.Equal(t, false, u.valid("https://example.com "))
	testutil.Equal(t, false, u.valid("\thttps://example.com"))
	testutil.Equal(t, false, u.valid(" data:image/png;base64,iVBORw0KGgo="))
	testutil.Equal(t, false, u.valid("data:image/png;base64,iVBORw0KGgo= "))

	// Disallowed schemes.
	testutil.Equal(t, false, u.valid("http://example.com"))
	testutil.Equal(t, false, u.valid("javascript:void(0)"))
	testutil.Equal(t, false, u.valid("data:image/svg+xml,<svg/>"))

	// Authority-less / opaque https URLs and embedded userinfo credentials must be rejected.
	testutil.Equal(t, false, u.valid("https:"))
	testutil.Equal(t, false, u.valid("https://"))
	testutil.Equal(t, false, u.valid("https:///"))
	testutil.Equal(t, false, u.valid("https://:443"))
	testutil.Equal(t, false, u.valid("https:evil.com"))
	testutil.Equal(t, false, u.valid("https://trusted.example@evil.example/"))
	testutil.Equal(t, false, u.valid("https://user:pass@example.com/"))

	// data: URIs must reject query and fragment components (including trailing bare "?").
	testutil.Equal(t, false, u.valid("data:image/png;base64,iVBORw0KGgo=?extra"))
	testutil.Equal(t, false, u.valid("data:image/png;base64,iVBORw0KGgo=?"))
	testutil.Equal(t, false, u.valid("data:image/png;base64,iVBORw0KGgo=#frag"))

	// Extended URI-bearing attributes are governed.
	for _, tc := range []struct{ tag, attr string }{
		{"meta", "content"},
		{"param", "value"},
		{"img", "dynsrc"},
		{"img", "lowsrc"},
		{"div", "xml:base"},
	} {
		applies, ok := u.ValidateURI(tc.tag, tc.attr, "https://example.com")
		testutil.Equal(t, true, applies)
		testutil.Equal(t, false, ok)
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
		applies, ok := u.ValidateURI(tc.tag, tc.attr, "https://example.com")
		testutil.Equal(t, true, applies)
		testutil.Equal(t, true, ok)
		applies, ok = u.ValidateURI(tc.tag, tc.attr, "javascript:void(0)")
		testutil.Equal(t, true, applies)
		testutil.Equal(t, false, ok)
		applies, ok = u.ValidateURI(tc.tag, tc.attr, "https://good.example https://evil.example")
		testutil.Equal(t, true, applies)
		testutil.Equal(t, false, ok)
	}

	// Typed-nil *URIs must fail closed without panicking.
	var nilURIs *URIs
	applies, ok = nilURIs.ValidateURI("a", "href", "https://example.com")
	testutil.Equal(t, true, applies)
	testutil.Equal(t, false, ok)
	testutil.Equal(t, false, nilURIs.validSet("https://example.com/a.png 1x"))
	testutil.True(t, nilURIs.Clone() == nil)
	testutil.True(t, nilURIs.CloneURIs() == nil)

	// Clone must deep-copy AllowSchemes and BlockRelative independently.
	orig := NewURIs()
	cloned := orig.Clone()
	cloned.BlockRelative = true
	cloned.AllowSchemes["http"] = nil
	testutil.Equal(t, false, orig.BlockRelative)
	_, origHasHTTP := orig.AllowSchemes["http"]
	testutil.Equal(t, false, origHasHTTP)
	testutil.Equal(t, true, cloned.valid("http://example.com"))
	testutil.Equal(t, false, orig.valid("http://example.com"))

	u.BlockRelative = true
	testutil.Equal(t, false, u.valid("/relative/path"))
	testutil.Equal(t, false, u.valid("//example.com/path"))
	testutil.Equal(t, true, u.valid("https://example.com/path"))

	// usemap same-document #fragment references remain allowed even when BlockRelative=true,
	// while non-fragment URLs are rejected.
	for _, tc := range []struct {
		val  string
		want bool
	}{
		{"#map1", true},
		{"#", false},
		{"https://example.com", false},
		{"/foo", false},
		{"//example.com", false},
		{"//00000000@#00", false},
		{"javascript:void(0)", false},
	} {
		applies, ok := u.ValidateURI("img", "usemap", tc.val)
		testutil.Equal(t, true, applies)
		testutil.Equal(t, tc.want, ok)
	}
}

func TestURIsValidSet(t *testing.T) {
	u := NewURIs()

	testutil.Equal(t, true, u.validSet("https://example.com/a.png 1x, https://example.com/b.png 2x"))
	testutil.Equal(t, true, u.validSet("https://example.com/a.png, https://example.com/b.png"))
	testutil.Equal(t, true, u.validSet("data:image/png;base64,iVBORw0KGgo= 1x, https://example.com/b.png 2x"))
	testutil.Equal(t, true, u.validSet("https://example.com/a.png 100w"))

	testutil.Equal(t, false, u.validSet(""))
	testutil.Equal(t, false, u.validSet(",https://example.com/a.png"))
	testutil.Equal(t, false, u.validSet("https://example.com/a.png,"))
	testutil.Equal(t, false, u.validSet("https://example.com/a.png 0w"))
	testutil.Equal(t, false, u.validSet("https://example.com/a.png 0x"))
	testutil.Equal(t, false, u.validSet("https://example.com/a.png +1w"))
	testutil.Equal(t, false, u.validSet("https://example.com/a.png 1x\u00a0, https://example.com/b.png"))
	testutil.Equal(t, false, u.validSet("https://example.com/a.png 1x, javascript:void(0) 2x"))
	testutil.Equal(t, false, u.validSet("//example.com/a.png 1x"))
}

func TestURIsExplainURI(t *testing.T) {
	u := NewURIs()

	cases := []struct {
		tag, attr, val string
		wantSubstr     string
	}{
		{"a", "href", "javascript:alert(1)", `scheme "javascript" is not allowed`},
		{"a", "href", "https://example.com/\u202e", "non-graphic/whitespace"},
		{"a", "href", "https://example.com/\xff", "invalid UTF-8"},
		{"a", "href", "//example.com/x", "protocol-relative"},
		{"a", "href", "https://user:pass@example.com/", "userinfo credentials"},
		{"a", "href", "https://:443", "missing hostname"},
		{"a", "href", "https:evil.com", "must include authority"},
		{"a", "href", "data:image/png;base64,iVBORw0KGgo=", "only allowed on image attributes"},
		{"img", "src", "data:image/svg+xml,<svg/>", "unsupported data: URI media type"},
		{"img", "src", "data:image/png;base64,iVBORw0KGgo=?", "query and fragment components are not allowed"},
		{"img", "src", "data:image/png;base64,not!valid!", "invalid base64"},
		{"img", "srcset", "https://example.com/a.png 0x", "invalid srcset descriptor"},
		{"img", "usemap", "https://example.com", "same-document #fragment"},
		{"iframe", "srcdoc", "<b>x</b>", "always blocked"},
		{"div", "xml:base", "https://example.com", "xml:base attribute is always blocked"},
	}
	for _, tc := range cases {
		applies, ok, reason := u.ExplainURI(tc.tag, tc.attr, tc.val)
		testutil.Equal(t, true, applies)
		testutil.Equal(t, false, ok)
		testutil.True(t, strings.Contains(reason, tc.wantSubstr))
	}
}

var uriFastSlowSamples = []string{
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
	"HTTPS://example.com", "HTTPS://example.com/wiki/Café?q=über#sección",
	"https://en.wikipedia.org/wiki/Café", "/wiki/München", "#sección",
	"https://example.com/\xff", "https://example.com/a\u00a0b", "https://example.com/a\u0085b",
	"https://example.com/a\u202eb", "https://example.com/a\u200db", "https://example.com/?q=\u202e", "#\u202e",
	"MAILTO:user@example.com", "DATA:image/png;base64,iVBORw0KGgo=",
	"DATA:image/png;base64,\niVBORw0KGgo=",
	"//00000000@#00",
}

func TestHasNetworkHostMalformedURLs(t *testing.T) {
	t.Parallel()
	for _, bad := range []string{
		"https://user@",
		"https://@",
		"https://[::1",
		"https://example.com:abc",
		"https://bad host",
		"https://bad host/a",
		"http:// b\n",
		"http://@\n",
	} {
		testutil.Equal(t, false, hasNetworkHost(bad))
	}
	for _, good := range []string{
		"https://example.com",
		"http://example.com:80/a?b=1#c",
		"https://[::1]/a",
	} {
		testutil.Equal(t, true, hasNetworkHost(good))
	}
}

func TestURIsFastPathMatchesSlowPath(t *testing.T) {
	t.Parallel()
	for _, allowHTTP := range []bool{false, true} {
		for _, blockRel := range []bool{false, true} {
			u := NewURIs()
			u.BlockRelative = blockRel
			if allowHTTP {
				u.AllowSchemes["http"] = nil
			}
			for _, s := range uriFastSlowSamples {
				for _, kind := range []uriattrs.Kind{uriattrs.External, uriattrs.Resource, uriattrs.ImageResource, uriattrs.Fragment} {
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

func FuzzURIsFastPathMatchesSlowPath(f *testing.F) {
	for _, s := range uriFastSlowSamples {
		f.Add(s)
	}
	kinds := []uriattrs.Kind{uriattrs.External, uriattrs.Resource, uriattrs.ImageResource, uriattrs.Fragment}
	f.Fuzz(func(t *testing.T, s string) {
		for _, allowHTTP := range []bool{false, true} {
			for _, blockRel := range []bool{false, true} {
				u := NewURIs()
				u.BlockRelative = blockRel
				if allowHTTP {
					u.AllowSchemes["http"] = nil
				}
				for _, kind := range kinds {
					fast := u.validForType(s, kind)
					slow, _ := u.explainForType(s, kind)
					if fast != slow {
						t.Errorf("allowHTTP=%v BlockRelative=%v kind=%v url=%q: fast=%v != slow=%v", allowHTTP, blockRel, kind, s, fast, slow)
					}
				}
			}
		}
	})
}
