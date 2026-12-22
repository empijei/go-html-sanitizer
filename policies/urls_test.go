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
	tst.Is(true, u.valid("mailto:user@example.com"), t)
	tst.Is(true, u.valid("data:image/png;base64,iVBORw0KGgo="), t)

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
