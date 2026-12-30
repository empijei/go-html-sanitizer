package policies

import "github.com/empijei/go-html-sanitizer/sanitize"

// Strict returns a [sanitize.PolicyBuilder] that removes all HTML tags, leaving
// only escaped text. Call Build on the returned builder to obtain an executable
// [sanitize.Policy].
//
// Note that because Remove is empty, text inside tags such as <script> or <style>
// is promoted as HTML-escaped text rather than discarded (safe in an HTML <body>
// context, though visible as text). Start from [Base] or set PolicyBuilder.Remove
// to [DefaultRemove] if you also want to discard the text content of those elements.
func Strict() *sanitize.PolicyBuilder {
	return &sanitize.PolicyBuilder{}
}
