package policies

import (
	"testing"

	"github.com/empijei/tst"
)

func TestMatchWXDescriptor(t *testing.T) {
	tst.Go(t)

	tst.Is(true, matchWidthOrDensityDescriptor("10w"), t)
	tst.Is(true, matchWidthOrDensityDescriptor("10x"), t)
	tst.Is(true, matchWidthOrDensityDescriptor("10.2x"), t)

	tst.Is(false, matchWidthOrDensityDescriptor("10.2w"), t)
	tst.Is(false, matchWidthOrDensityDescriptor("-10.2x"), t)
	tst.Is(false, matchWidthOrDensityDescriptor("-1w"), t)
	tst.Is(false, matchWidthOrDensityDescriptor("10r"), t)
}

func TestURIsValid(t *testing.T) {
	tst.Go(t)
	u := NewURIs()

	tst.Is(true, u.valid("https://example.com/path"), t)
	tst.Is(true, u.valid("/relative/path"), t)
	tst.Is(true, u.valid("#fragment"), t)
	tst.Is(true, u.validForType("mailto:user@example.com", uriExternal), t)
	tst.Is(false, u.validForType("mailto:user@example.com", uriImageResource), t)
	tst.Is(true, u.validForType("data:image/png;base64,iVBORw0KGgo=", uriImageResource), t)
	tst.Is(false, u.validForType("data:image/png;base64,iVBORw0KGgo=", uriExternal), t)

	// data: URIs require ;base64, and valid non-empty base64 payload.
	tst.Is(false, u.valid("data:image/png;notbase64,AAAA"), t)
	tst.Is(false, u.valid("data:image/png,rawdata"), t)
	tst.Is(false, u.valid("data:image/png;base64"), t)
	tst.Is(false, u.valid("data:image/png;base64,"), t)
	tst.Is(false, u.valid("data:image/png;base64,not!valid!base64"), t)

	// iframe.srcdoc is blocked and xlink:href is validated.
	v, ok := u.Validator("iframe", "srcdoc")
	tst.Is(true, ok, t)
	tst.Is(false, v("<b>hi</b>"), t)

	v, ok = u.Validator("a", "xlink:href")
	tst.Is(true, ok, t)
	tst.Is(true, v("https://example.com"), t)
	tst.Is(false, v("javascript:void(0)"), t)

	// Protocol-relative URLs must be rejected even when BlockRelative is false.
	tst.Is(false, u.valid("//example.com/path"), t)
	tst.Is(false, u.valid("///example.com/path"), t)
	tst.Is(false, u.valid("//example.com"), t)

	// Leading/trailing whitespace must be rejected.
	tst.Is(false, u.valid(" https://example.com"), t)
	tst.Is(false, u.valid("https://example.com "), t)
	tst.Is(false, u.valid("\thttps://example.com"), t)
	tst.Is(false, u.valid(" data:image/png;base64,iVBORw0KGgo="), t)
	tst.Is(false, u.valid("data:image/png;base64,iVBORw0KGgo= "), t)

	// Disallowed schemes.
	tst.Is(false, u.valid("http://example.com"), t)
	tst.Is(false, u.valid("javascript:void(0)"), t)
	tst.Is(false, u.valid("data:image/svg+xml,<svg/>"), t)

	u.BlockRelative = true
	tst.Is(false, u.valid("/relative/path"), t)
	tst.Is(false, u.valid("//example.com/path"), t)
	tst.Is(true, u.valid("https://example.com/path"), t)
}

func TestURIsValidSet(t *testing.T) {
	tst.Go(t)
	u := NewURIs()

	tst.Is(true, u.validSet("https://example.com/a.png 1x, https://example.com/b.png 2x"), t)
	tst.Is(true, u.validSet("https://example.com/a.png, https://example.com/b.png"), t)
	tst.Is(true, u.validSet("data:image/png;base64,iVBORw0KGgo= 1x, https://example.com/b.png 2x"), t)
	tst.Is(true, u.validSet("https://example.com/a.png 100w"), t)

	tst.Is(false, u.validSet(""), t)
	tst.Is(false, u.validSet(",https://example.com/a.png"), t)
	tst.Is(false, u.validSet("https://example.com/a.png,"), t)
	tst.Is(false, u.validSet("https://example.com/a.png 0w"), t)
	tst.Is(false, u.validSet("https://example.com/a.png 1x, javascript:void(0) 2x"), t)
	tst.Is(false, u.validSet("//example.com/a.png 1x"), t)
}
