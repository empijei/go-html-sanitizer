// Package sanitize implements a DOM-based HTML sanitizer.
package sanitize

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"

	"github.com/empijei/go-html-sanitizer/internal/mpool"
	"golang.org/x/net/html"
)

type (
	// TagName is a tag name (without the <>).
	//
	// It is the lowercase string representing the tag.
	TagName = string
	// AttributeName is an attribute name.
	//
	// If an attribute requires a namespace, it can be prefixed as "namespace:key".
	AttributeName = string

	// AttributeFilter is a function that can be used to decide whether to keep an
	// attribute.
	AttributeFilter func(attrValue string) (keep bool)

	// Filter matches specific tags and attributes.
	Filter map[TagName]map[AttributeName]AttributeFilter

	// AttributeModifier allows to modify a slice of attributes for a node.
	AttributeModifier func(tag TagName, attrs *[]html.Attribute)

	// Modifier allows to modify tag attributes.
	Modifier map[TagName][]AttributeModifier
)

const (
	// AllTags allows to specify rules that apply to all tags.
	//
	// In [Policy.Allow], tag-specific attribute rules in Allow or Must take
	// precedence over AllTags: a more specific rule on a tag can either tighten
	// or loosen (for example, with a nil allow-all filter) an attribute filter
	// configured under AllTags.
	AllTags TagName = "*"

	// DefaultMaxDepth is the default maximum DOM tree nesting depth enforced
	// when [Policy.MaxDepth] is <= 0.
	DefaultMaxDepth = 512
)

var errMaxDepthExceeded = errors.New("maximum DOM nesting depth exceeded")

// URIs is a validator that checks whether the given tag/attribute combination is supposed
// to be a URI and, if so, returns the appropriate filter for it.
type URIs interface {
	Validator(tag TagName, attr AttributeName) (validator AttributeFilter, applies bool)
}

// Policy is a policy to sanitize HTML.
//
// TextNodes and ElementNodes are the only type of nodes that are kept.
// All tag and attribute keys configured in Policy maps must be lowercase.
//
// Once a policy is built, it's safe for concurrent use as long as its fields are
// not modified. Use [Policy.Clone] before mutating an existing policy.
type Policy struct {
	// Allow is the tags allowlist. Adding tags and attributes here means that those
	// tags may appear with any (or none) of the specified attributes.
	//
	// If a tag appears with a nil value, it's allowed, but with no attributes.
	//
	// If an AttributeFilter doesn't match the given attribute, the whole attribute is removed.
	//
	// A nil AttributeFilter is treated like an allow-all.
	//
	// The special value [AllTags] can be used to allow attributes on all tags.
	// Tag-specific rules in Allow or Must take precedence over [AllTags], so a
	// more specific rule for a tag can tighten or loosen (e.g. via a nil filter)
	// a filter set under [AllTags].
	//
	// Rules are applied after modifiers.
	Allow Filter
	// Must specifies mandatory attributes for tags allowed by Allow.
	//
	// Must is strictly a constraint and does not implicitly allow a tag: a tag
	// must still be present in Allow to be kept. Allowed tags that also appear
	// in Must are kept if and only if they have all the attributes specified
	// (matching their filters, if non-nil). [AllTags] is not supported in Must.
	//
	// Attributes listed in Must for an allowed tag are also permitted during
	// attribute filtering even if not repeated in Allow. As with Allow, a
	// tag-specific entry in Must takes precedence over [AllTags] and can loosen
	// a global filter (for example, with a nil AttributeFilter).
	Must Filter
	// URIs is the policy applied to URIs.
	//
	// For an attribute that contains a URI value to be allowed, it needs to both
	// be allowed by Allow and pass the additional URI check.
	//
	// A nil policy will block all attributes that might contain a URI.
	URIs URIs
	// Style optionally enables and filters inline HTML "style" attributes on
	// allowed tags without needing to list "style" in Allow.
	//
	// When non-nil, each "style" attribute is tokenized, screened against unsafe
	// CSS constructs, filtered through Style, and stripped if empty. If Allow or
	// Must also defines an AttributeFilter for "style", it is evaluated in
	// addition to Style.
	Style StyleFilter
	// ModifyAttributes allows to modify attributes for nodes.
	//
	// Modify is executed before filters, so attributes that are added or modified
	// need to still be valid according to the policy. Use [SetAttribute] instead
	// of raw slice append so existing user-supplied attributes cannot shadow
	// enforced attributes.
	//
	// Modifiers MUST NOT be nil.
	ModifyAttributes Modifier
	// Remove allows to optionally specify tags that should be completely removed,
	// including all their children.
	//
	// This overrides Allow.
	//
	// The tags are replaced with the specified (possibly empty) string.
	Remove map[TagName]string
	// MaxDepth limits the maximum DOM nesting depth accepted during sanitization
	// to prevent stack exhaustion during recursive HTML rendering.
	//
	// A value <= 0 defaults to [DefaultMaxDepth]. Inputs exceeding MaxDepth fail
	// closed, reporting an error to errSink and producing empty output.
	MaxDepth int
}

// Clone returns a deep copy of the policy's maps and modifier slices so the
// returned policy can be modified safely without affecting the original.
// The URIs interface value and function fields (filters, modifiers, Style) are
// copied as-is.
func (p *Policy) Clone() *Policy {
	if p == nil {
		return nil
	}
	cp := &Policy{
		URIs:     p.URIs,
		Style:    p.Style,
		Remove:   maps.Clone(p.Remove),
		MaxDepth: p.MaxDepth,
	}
	if p.Allow != nil {
		cp.Allow = make(Filter, len(p.Allow))
		for k, v := range p.Allow {
			cp.Allow[k] = maps.Clone(v)
		}
	}
	if p.Must != nil {
		cp.Must = make(Filter, len(p.Must))
		for k, v := range p.Must {
			cp.Must[k] = maps.Clone(v)
		}
	}
	if p.ModifyAttributes != nil {
		cp.ModifyAttributes = make(Modifier, len(p.ModifyAttributes))
		for k, v := range p.ModifyAttributes {
			cp.ModifyAttributes[k] = slices.Clone(v)
		}
	}
	return cp
}

// SetAttribute sets or replaces the attribute named key in attrs with val,
// removing any duplicate entries with the same key. If key contains a ":"
// prefix (e.g. "xlink:href"), the portion before ":" is treated as the
// attribute namespace.
//
// Prefer SetAttribute over raw slice append in custom [AttributeModifier]
// functions so user-supplied attributes cannot shadow policy-enforced values.
func SetAttribute(attrs *[]html.Attribute, key AttributeName, val string) {
	if attrs == nil {
		return
	}
	var ns, local string
	if before, after, ok := strings.Cut(key, ":"); ok {
		ns, local = before, after
	} else {
		local = key
	}
	found := false
	out := (*attrs)[:0]
	for _, a := range *attrs {
		if a.Namespace == ns && a.Key == local {
			if !found {
				a.Val = val
				out = append(out, a)
				found = true
			}
			continue // drop duplicate occurrences
		}
		out = append(out, a)
	}
	if !found {
		out = append(out, html.Attribute{Namespace: ns, Key: local, Val: val})
	}
	*attrs = out
}

var nopErrSink = func(string, error) {}

// Sanitize applies the policy to the given HTML reader.
//
// Errors are only returned if I/O fails. Sanitization never generates errors.
func (p *Policy) Sanitize(dst io.Writer, src io.Reader) error {
	return p.SanitizeInspect(dst, src, nopErrSink)
}

type errReader struct {
	r   io.Reader
	err error
}

func (e *errReader) Read(p []byte) (int, error) {
	n, err := e.r.Read(p)
	if err != nil && !errors.Is(err, io.EOF) && e.err == nil {
		e.err = err
	}
	return n, err
}

// SanitizeInspect is like Sanitize, but allows to pass an inspect function that
// collects potential sanitizer errors when they happen.
func (p *Policy) SanitizeInspect(dst io.Writer, src io.Reader, errSink func(msg string, err error)) error {
	if errSink == nil {
		errSink = nopErrSink
	}
	if p == nil {
		errSink("sanitize", errors.New("nil policy"))
		return nil
	}
	if dst == nil {
		return errors.New("nil destination writer")
	}
	if src == nil {
		return nil
	}
	var buf bytes.Buffer
	ok, ioErr := p.sanitizeToBuffer(&buf, src, errSink)
	if ioErr != nil {
		return ioErr
	}
	if !ok {
		return nil
	}
	_, err := io.Copy(dst, &buf)
	return err
}

func (p *Policy) sanitizeToBuffer(buf *bytes.Buffer, src io.Reader, errSink func(msg string, err error)) (ok bool, ioErr error) {
	defer func() {
		if r := recover(); r != nil {
			errSink("panic in sanitize", fmt.Errorf("recovered panic: %v", r))
			ok = false
			ioErr = nil
		}
	}()
	er := &errReader{r: src}
	fr, err := parseInBody(er)
	if err != nil {
		errSink("parse", err)
		if er.err != nil {
			return false, er.err
		}
		return false, nil
	}
	if err := p.sanitizeDOM(fr); err != nil {
		errSink("sanitize", err)
		return false, nil
	}
	for desc := range fr.fakeRoot.ChildNodes() {
		if err := html.Render(buf, desc); err != nil {
			errSink("render", err)
			return false, nil
		}
	}
	return true, nil
}

// SanitizeBytes is like sanitize, but works on byte slices.
func (p *Policy) SanitizeBytes(in []byte) []byte {
	var sb bytes.Buffer
	_ = p.Sanitize(&sb, bytes.NewReader(in))
	return sb.Bytes()
}

// SanitizeString is like sanitize, but works on strings.
func (p *Policy) SanitizeString(in string) string {
	var sb strings.Builder
	_ = p.Sanitize(&sb, strings.NewReader(in))
	return sb.String()
}

type depthNode struct {
	node  *html.Node
	depth int
}

// isLiteralChildTag reports whether html.Render writes TextNode children of tag
// literally without HTML escaping (WHATWG HTML 13.3 / x/net/html render.go).
func isLiteralChildTag(tag string) bool {
	switch tag {
	case "iframe", "noembed", "noframes", "noscript", "plaintext", "script", "style", "xmp":
		return true
	default:
		return false
	}
}

func (p *Policy) sanitizeDOM(fr *fragment) error {
	var remove []*html.Node
	uris := p.URIs
	if uris == nil {
		uris = defaultURIPolicy
	}
	maxDepth := p.MaxDepth
	if maxDepth <= 0 {
		maxDepth = DefaultMaxDepth
	}
	globAllow := p.Allow[AllTags]
	globModif := p.ModifyAttributes[AllTags]

	// Iterative pre-order DFS so deeply nested inputs cannot exhaust the Go
	// call stack during traversal or subsequent recursive html.Render.
	var stack []depthNode
	for c := fr.fakeRoot.LastChild; c != nil; c = c.PrevSibling {
		stack = append(stack, depthNode{node: c, depth: 1})
	}
	for len(stack) > 0 {
		cur := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		n := cur.node
		switch n.Type {
		case html.TextNode:
			continue // Text is always safe
		case html.ErrorNode, html.DocumentNode, html.CommentNode, html.DoctypeNode, html.RawNode:
			if cur.depth > maxDepth {
				return errMaxDepthExceeded
			}
			// Remove everything else, including comments.
			remove = append(remove, n)
			for c := n.LastChild; c != nil; c = c.PrevSibling {
				stack = append(stack, depthNode{node: c, depth: cur.depth + 1})
			}
			continue
		case html.ElementNode:
			if cur.depth > maxDepth {
				return errMaxDepthExceeded
			}
			// Run the sanitizer
		}
		tagName := n.Data
		if replace, ok := p.Remove[tagName]; ok {
			replaceWithText(n, replace)
			continue
		}
		if n.Namespace != "" {
			// Drop foreign-content subtrees (e.g. SVG, MathML) completely so
			// foreign elements are never matched against HTML allowlists or
			// promoted into the HTML namespace.
			replaceWithText(n, "")
			continue
		}
		if tagName == "plaintext" {
			// html.Render never emits a closing tag for <plaintext>, which would
			// swallow the remainder of the host document. Always unwrap it so its
			// text content is HTML-escaped.
			remove = append(remove, n)
			for c := n.LastChild; c != nil; c = c.PrevSibling {
				stack = append(stack, depthNode{node: c, depth: cur.depth + 1})
			}
			continue
		}

		allowAttrs, allowedTag := p.Allow[tagName]
		if !allowedTag {
			remove = append(remove, n)
			for c := n.LastChild; c != nil; c = c.PrevSibling {
				stack = append(stack, depthNode{node: c, depth: cur.depth + 1})
			}
			continue
		}
		mustAttrs, mustTag := p.Must[tagName]
		p.dedupeAttributes(n)
		p.applyModifiers(globModif, tagName, n)
		if p.Style != nil {
			sanitizeStyleAttr(tagName, &n.Attr, p.Style)
		}
		p.filterAttributes(n, uris, tagName, globAllow, allowAttrs, mustAttrs)
		if mustTag && !p.checkMust(mustAttrs, n) {
			remove = append(remove, n)
			for c := n.LastChild; c != nil; c = c.PrevSibling {
				stack = append(stack, depthNode{node: c, depth: cur.depth + 1})
			}
			continue
		}
		if isLiteralChildTag(tagName) {
			// html.Render writes TextNode children of these elements literally
			// without escaping; strip all children so raw markup/scripts/styles
			// cannot survive unescaped.
			removeChildren(n)
			continue
		}
		for c := n.LastChild; c != nil; c = c.PrevSibling {
			stack = append(stack, depthNode{node: c, depth: cur.depth + 1})
		}
	}
	for _, r := range remove {
		if err := removeNode(r); err != nil {
			return err
		}
	}
	return nil
}

var mustAttrPool = mpool.New[AttributeName, AttributeFilter]()

func (*Policy) checkMust(mustAttrs map[AttributeName]AttributeFilter, n *html.Node) (keep bool) {
	mustAttrs, release := mustAttrPool.Clone(mustAttrs)
	defer release()
	for _, attr := range n.Attr {
		key := getKey(attr)
		mflt, ok := mustAttrs[key]
		if !ok {
			continue
		}
		if mflt == nil || mflt(attr.Val) {
			delete(mustAttrs, key) // Passed the check
			continue
		}
		break
	}
	return len(mustAttrs) == 0 // All checks passed
}

func (p *Policy) applyModifiers(globModif []AttributeModifier, tagName string, n *html.Node) {
	for _, mod := range globModif {
		if mod == nil {
			continue
		}
		mod(tagName, &n.Attr)
	}
	mods, ok := p.ModifyAttributes[tagName]
	if ok {
		for _, mod := range mods {
			if mod == nil {
				continue
			}
			mod(tagName, &n.Attr)
		}
	}
}

var seenPool = mpool.New[string, struct{}]()

// dedupeAttributes removes duplicate attributes from n, keeping the first
// occurrence of each attribute key (matching HTML5 parsing semantics).
// It runs before modifiers so modifiers cannot be bypassed by duplicate
// attributes.
func (p *Policy) dedupeAttributes(n *html.Node) {
	if len(n.Attr) <= 1 {
		return
	}
	seen, release := seenPool.Get()
	defer release()
	filterAttributes(n, func(_ *html.Node, attr html.Attribute) (keep bool) {
		key := getKey(attr)
		if _, ok := seen[key]; ok {
			return false
		}
		seen[key] = struct{}{}
		return true
	})
}

func (p *Policy) filterAttributes(n *html.Node, uris URIs, tagName string, globAllow, allowAttrs, mustAttrs map[AttributeName]AttributeFilter) {
	seen, release := seenPool.Get()
	defer release()
	filterAttributes(n, func(_ *html.Node, attr html.Attribute) (keep bool) {
		key := getKey(attr)
		if _, ok := seen[key]; ok {
			return false // duplicate attribute
		}
		seen[key] = struct{}{}

		if v, applies := uris.Validator(tagName, key); applies && !v(attr.Val) {
			return false
		}

		aFlt, inAllow := allowAttrs[key]
		mFlt, inMust := mustAttrs[key]
		if inAllow || inMust {
			if inAllow && aFlt != nil && !aFlt(attr.Val) {
				return false
			}
			if inMust && mFlt != nil && !mFlt(attr.Val) {
				return false
			}
			return true
		}
		if gFlt, inGlob := globAllow[key]; inGlob {
			return gFlt == nil || gFlt(attr.Val)
		}
		if p.Style != nil && attr.Namespace == "" && attr.Key == "style" {
			return true
		}
		return false
	})
}

func getKey(attr html.Attribute) string {
	key := attr.Key
	if attr.Namespace != "" {
		return attr.Namespace + ":" + attr.Key
	}
	return key
}

// Add inserts all the provided modifiers so that all are applied.
func (m *Modifier) Add(other Modifier) {
	if m == nil {
		return
	}
	if (*m) == nil && other != nil {
		(*m) = Modifier{}
	}
	for tag, otherModif := range other {
		pModif, ok := (*m)[tag]
		if !ok {
			(*m)[tag] = slices.Clone(otherModif)
			continue
		}
		(*m)[tag] = append(pModif, otherModif...)
	}
}
