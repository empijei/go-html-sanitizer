package sanitize

import "github.com/empijei/go-html-sanitizer/internal/uriattrs"

type simpleURI struct{}

func block(string) bool { return false }

func (simpleURI) Validator(tag TagName, attr AttributeName) (validator AttributeFilter, applies bool) {
	if _, ok := uriattrs.Lookup(tag, attr); ok {
		return block, true
	}
	return nil, false
}

func (simpleURI) ValidateURI(tag TagName, attr AttributeName, _ string) (applies bool, ok bool) {
	if _, found := uriattrs.Lookup(tag, attr); found {
		return true, false
	}
	return false, true
}

var defaultURIPolicy = simpleURI{}
