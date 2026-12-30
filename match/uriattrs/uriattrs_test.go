package uriattrs

import "testing"

func TestTableMatchesFastFilter(t *testing.T) {
	t.Parallel()
	for tag, attrs := range table {
		for attr, want := range attrs {
			if !isURIAttributeName(attr) {
				t.Errorf("isURIAttributeName(%q) = false, want true (tag %q)", attr, tag)
			}
			got, ok := Lookup(tag, attr)
			if !ok || got != want {
				t.Errorf("Lookup(%q, %q) = (%v, %v), want (%v, true)", tag, attr, got, ok, want)
			}
		}
	}
	for _, tc := range []struct {
		tag, attr string
		want      Kind
	}{
		{"div", "xml:base", Blocked},
		{"a", "xlink:href", External},
		{"img", "usemap", Fragment},
		{"input", "usemap", Fragment},
		{"object", "usemap", Fragment},
	} {
		if !isURIAttributeName(tc.attr) {
			t.Errorf("isURIAttributeName(%q) = false, want true", tc.attr)
		}
		got, ok := Lookup(tc.tag, tc.attr)
		if !ok || got != tc.want {
			t.Errorf("Lookup(%q, %q) = (%v, %v), want (%v, true)", tc.tag, tc.attr, got, ok, tc.want)
		}
	}
	for _, tc := range []struct{ tag, attr string }{
		{"div", "id"},
		{"div", "href"},
		{"unknown", "src"},
	} {
		if _, ok := Lookup(tc.tag, tc.attr); ok {
			t.Errorf("Lookup(%q, %q) returned ok=true, want false", tc.tag, tc.attr)
		}
	}
}
