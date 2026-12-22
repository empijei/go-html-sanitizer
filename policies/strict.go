package policies

import "github.com/empijei/go-html-sanitizer/sanitize"

// Strict returns a policy that removes all HTML tags, leaving only escaped text.
//
// Note that because Remove is empty, text inside tags such as <script> or <style>
// is promoted as HTML-escaped text rather than discarded (safe in an HTML <body>
// context, though visible as text). Set Policy.Remove if you also want to discard
// the text content of those elements.
func Strict() *sanitize.Policy {
	return &sanitize.Policy{}
}
