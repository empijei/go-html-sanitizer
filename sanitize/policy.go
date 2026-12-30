// Package sanitize implements a DOM-based HTML sanitizer.
//
// Unlike token-based sanitizers, sanitize parses untrusted HTML fragments in a
// <body> context using golang.org/x/net/html, applies an allowlist policy to
// the resulting DOM tree, and renders balanced, canonical HTML.
//
// Configure a policy with [PolicyBuilder] and compile it with
// [PolicyBuilder.Build] to obtain an immutable, concurrency-safe [*Policy].
// Build policies once at startup and reuse them across goroutines.
//
// For ready-to-use builders such as UserGeneratedContent and Base, see the
// github.com/empijei/go-html-sanitizer/policies package. For linear-time
// attribute value matchers, see github.com/empijei/go-html-sanitizer/match.
//
// Sanitized output is only safe to embed as HTML children inside a standard
// <body> flow container (such as <div> or <span>), not inside attributes,
// rawtext elements (<script>, <style>, <textarea>, <title>, <noscript>), or
// foreign-content elements (<svg>, <math>).
package sanitize

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"sync"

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

	// Attributes maps allowed attribute names to their value filters for a single tag.
	Attributes = map[AttributeName]AttributeFilter

	// Filter matches specific tags and attributes.
	Filter map[TagName]Attributes

	// AttributeModifier modifies a slice of attributes for an element node.
	AttributeModifier func(tag TagName, attrs *[]html.Attribute)

	// Modifier maps tag names (or [AllTags]) to slices of attribute modifiers.
	Modifier map[TagName][]AttributeModifier
)

// NoAttributes is a sentinel indicating that a tag is allowed with no
// attributes. It is equivalent to a nil [Attributes] map.
var NoAttributes Attributes

// AnyValue is an [AttributeFilter] that permits any attribute value (subject to
// [PolicyBuilder.URIs] checks for URI-bearing attributes).
//
// Pass AnyValue explicitly rather than nil: [PolicyBuilder.Build] rejects nil
// AttributeFilter entries so omitted filters never fail open.
func AnyValue(string) bool { return true }

// AllTags is a special [TagName] that applies rules to all allowed tags.
//
// In [PolicyBuilder.Allow], tag-specific attribute rules in Allow or Must take
// precedence over AllTags: a more specific rule on a tag can either tighten
// or loosen (for example, with [AnyValue]) an attribute filter configured
// under AllTags.
//
// In [PolicyBuilder.ModifyAttributes], modifiers registered under AllTags run
// before tag-specific modifiers. AllTags is not supported in
// [PolicyBuilder.Must] or [PolicyBuilder.Remove].
const AllTags TagName = "*"

// DefaultMaxDepth is the default maximum DOM tree nesting depth enforced
// when [PolicyBuilder.MaxDepth] is <= 0.
const DefaultMaxDepth = 512

var errMaxDepthExceeded = errors.New("maximum DOM nesting depth exceeded")

// URIs is a validator that checks whether the given tag/attribute combination is supposed
// to be a URI and, if so, returns the appropriate filter for it.
type URIs interface {
	Validator(tag TagName, attr AttributeName) (validator AttributeFilter, applies bool)
}

// CloneableURIs is an optional interface that a [URIs] implementation may
// implement so [PolicyBuilder.Build] and [PolicyBuilder.Clone] can deep-copy it
// and prevent shared mutable state between builders and built policies.
type CloneableURIs interface {
	URIs
	CloneURIs() URIs
}

// ExplainingURIs is an optional interface that a [URIs] implementation may
// implement to provide human-readable rejection details when
// [Inspector.OnEvent] is set. It is never called when OnEvent is nil.
type ExplainingURIs interface {
	URIs
	ExplainURI(tag TagName, attr AttributeName, val string) (applies bool, ok bool, reason string)
}

// ValidatingURIs is an optional interface that a [URIs] implementation may
// implement to validate its configuration during [PolicyBuilder.Build].
type ValidatingURIs interface {
	URIs
	ValidateURIs() error
}

func cloneURIs(u URIs) URIs {
	if u == nil {
		return nil
	}
	if cu, ok := u.(CloneableURIs); ok {
		return cu.CloneURIs()
	}
	return u
}

// PolicyBuilder configures an HTML sanitization policy. Call [PolicyBuilder.Build]
// to compile it into an immutable, concurrency-safe [Policy].
//
// All tag and attribute keys configured in PolicyBuilder maps must be lowercase.
type PolicyBuilder struct {
	// Allow is the tags allowlist. Adding tags and attributes here means that those
	// tags may appear with any (or none) of the specified attributes.
	//
	// If a tag maps to [NoAttributes] (nil), the tag is allowed with no attributes.
	//
	// Every AttributeFilter in an Attributes map must be non-nil; use [AnyValue]
	// to allow any attribute value. If an AttributeFilter returns false, the
	// attribute is removed. If the same attribute is specified in both Allow and
	// Must for a tag, both filters must return true.
	//
	// The special value [AllTags] can be used to allow attributes on all tags.
	// Tag-specific rules in Allow or Must take precedence over [AllTags], so a
	// more specific rule for a tag can tighten or loosen (e.g. via [AnyValue])
	// a filter set under [AllTags].
	//
	// Rules are applied after modifiers.
	Allow Filter
	// Must specifies mandatory attributes for tags allowed by Allow.
	//
	// Must is strictly a constraint and does not implicitly allow a tag: a tag
	// must still be present in Allow to be kept. Allowed tags that also appear
	// in Must are kept if and only if they have all the attributes specified
	// (matching their filters). [AllTags] is not supported in Must.
	//
	// Attributes listed in Must for an allowed tag are also permitted during
	// attribute filtering even if not repeated in Allow; if an attribute appears
	// in both Allow and Must for the same tag, both filters must pass. As with
	// Allow, a tag-specific entry in Must takes precedence over [AllTags] and can
	// loosen a global filter (for example, with [AnyValue]).
	Must Filter
	// URIs is the policy applied to URI-bearing attributes.
	//
	// For an attribute that contains a URI value to be kept, it must be allowed
	// by Allow or Must and pass the URI check.
	//
	// A nil policy blocks all attributes that might contain a URI.
	URIs URIs
	// Style optionally enables and filters inline HTML "style" attributes on
	// allowed tags without needing to list "style" in Allow.
	//
	// When non-nil, each "style" attribute is tokenized, screened against unsafe
	// CSS constructs, filtered through Style, and stripped if empty. If Allow or
	// Must also defines an AttributeFilter for "style", it is evaluated in
	// addition to Style.
	Style StyleFilter
	// ModifyAttributes modifies element attributes before attribute filtering.
	//
	// Modifiers registered under [AllTags] run before tag-specific modifiers.
	// Because modifiers run before filtering, any added or modified attributes
	// must still satisfy Allow, Must, and URIs. Use [SetAttribute] instead of
	// raw slice append so existing user-supplied attributes cannot shadow
	// enforced attributes. Nil modifier entries are ignored.
	ModifyAttributes Modifier
	// Remove specifies tags whose entire subtrees (the tag and all its children)
	// should be discarded and replaced with the mapped (possibly empty) text
	// string.
	//
	// Remove takes precedence over Allow, Must, and ModifyAttributes. [AllTags]
	// is not supported in Remove.
	Remove map[TagName]string
	// MaxDepth limits the maximum DOM nesting depth accepted during sanitization
	// to prevent stack exhaustion during recursive HTML rendering.
	//
	// A value <= 0 defaults to [DefaultMaxDepth]. Inputs exceeding MaxDepth fail
	// closed, reporting an error to [Inspector.OnError] (when using
	// [Policy.SanitizeInspect]) and producing empty output.
	MaxDepth int

	buildHooks []func(*PolicyBuilder) error
}

// OnBuild registers a hook that runs on an isolated copy of the builder at the
// start of [PolicyBuilder.Build], before validation and compilation.
//
// Hooks are copied by [PolicyBuilder.Clone] and allow reusable policy helpers
// (such as attribute modifiers) to reconcile Allow/Must rules regardless of
// configuration order without mutating the caller's builder during Build.
func (b *PolicyBuilder) OnBuild(hook func(*PolicyBuilder) error) {
	if b == nil || hook == nil {
		return
	}
	b.buildHooks = append(b.buildHooks, hook)
}

// Clone returns a deep copy of the builder's maps, modifier slices, and
// (when implementing [CloneableURIs]) URI policy so the returned builder can be
// modified safely without affecting the original.
func (b *PolicyBuilder) Clone() *PolicyBuilder {
	if b == nil {
		return nil
	}
	cp := &PolicyBuilder{
		URIs:       cloneURIs(b.URIs),
		Style:      b.Style,
		Remove:     maps.Clone(b.Remove),
		MaxDepth:   b.MaxDepth,
		buildHooks: slices.Clone(b.buildHooks),
	}
	if b.Allow != nil {
		cp.Allow = make(Filter, len(b.Allow))
		for k, v := range b.Allow {
			cp.Allow[k] = maps.Clone(v)
		}
	}
	if b.Must != nil {
		cp.Must = make(Filter, len(b.Must))
		for k, v := range b.Must {
			cp.Must[k] = maps.Clone(v)
		}
	}
	if b.ModifyAttributes != nil {
		cp.ModifyAttributes = make(Modifier, len(b.ModifyAttributes))
		for k, v := range b.ModifyAttributes {
			cp.ModifyAttributes[k] = slices.Clone(v)
		}
	}
	return cp
}

// fastURIValidator is an optional fast path (implemented by *policies.URIs and
// defaultURIPolicy) that validates URI attributes without allocating a closure.
type fastURIValidator interface {
	ValidateURI(tag TagName, attr AttributeName, val string) (applies bool, ok bool)
}

// MustBuild is like [PolicyBuilder.Build], but panics if building fails.
// It is intended for initializing package-level policies from static
// configurations.
func (b *PolicyBuilder) MustBuild() *Policy {
	p, err := b.Build()
	if err != nil {
		panic(err)
	}
	return p
}

// Build validates and compiles the builder into an immutable, concurrency-safe
// [Policy]. Subsequent mutations to the builder do not affect the returned Policy.
func (b *PolicyBuilder) Build() (*Policy, error) {
	if b == nil {
		return nil, errors.New("nil policy builder")
	}
	src := b
	if len(b.buildHooks) > 0 {
		wb := b.Clone()
		wb.buildHooks = nil
		for _, hook := range b.buildHooks {
			if err := hook(wb); err != nil {
				return nil, err
			}
		}
		src = wb
	}
	allow, err := cloneAndCheckFilter("allow", src.Allow)
	if err != nil {
		return nil, err
	}
	must, err := cloneAndCheckFilter("must", src.Must)
	if err != nil {
		return nil, err
	}
	var modifs Modifier
	if src.ModifyAttributes != nil {
		modifs = make(Modifier, len(src.ModifyAttributes))
		for k, v := range src.ModifyAttributes {
			if k != AllTags && strings.ToLower(k) != k {
				return nil, fmt.Errorf("policy modify attributes: tag %q must be lowercase", k)
			}
			modifs[k] = compactModifiers(v)
		}
	}
	var remove map[TagName]string
	if src.Remove != nil {
		remove = make(map[TagName]string, len(src.Remove))
		for tag, replace := range src.Remove {
			if tag == AllTags {
				return nil, fmt.Errorf("policy remove: AllTags (%q) is not supported in Remove", AllTags)
			}
			if strings.ToLower(tag) != tag {
				return nil, fmt.Errorf("policy remove: tag %q must be lowercase", tag)
			}
			remove[tag] = replace
		}
	}
	clonedURIs := cloneURIs(src.URIs)
	if vu, ok := clonedURIs.(ValidatingURIs); ok {
		if err := vu.ValidateURIs(); err != nil {
			return nil, fmt.Errorf("policy URIs: %w", err)
		}
	}
	fastURIs, _ := clonedURIs.(fastURIValidator)

	rules := compileTagRules(allow, must, modifs, remove)

	return &Policy{
		rules:     rules,
		globAllow: allow[AllTags],
		globModif: modifs[AllTags],
		uris:      clonedURIs,
		fastURIs:  fastURIs,
		style:     src.Style,
		maxDepth:  src.MaxDepth,
	}, nil
}

func compactModifiers(mods []AttributeModifier) []AttributeModifier {
	var out []AttributeModifier
	for _, m := range mods {
		if m != nil {
			out = append(out, m)
		}
	}
	return out
}

type tagRule struct {
	remove         bool
	removeReplace  string
	allowed        bool
	allowAttrs     Attributes
	mustAttrs      Attributes
	modifiers      []AttributeModifier
	isLiteralChild bool
	isPlaintext    bool
}

func compileTagRules(allow, must Filter, modifs Modifier, remove map[TagName]string) map[TagName]*tagRule {
	n := len(allow) + len(remove)
	if n == 0 {
		return nil
	}
	rules := make(map[TagName]*tagRule, n+1)
	get := func(tag TagName) *tagRule {
		r := rules[tag]
		if r == nil {
			r = &tagRule{}
			rules[tag] = r
		}
		return r
	}
	for tag, replace := range remove {
		r := get(tag)
		r.remove = true
		r.removeReplace = replace
	}
	for tag, attrs := range allow {
		if tag == AllTags {
			continue
		}
		r := get(tag)
		if r.remove {
			continue
		}
		if tag == "plaintext" {
			r.isPlaintext = true
			continue
		}
		r.allowed = true
		r.allowAttrs = attrs
		r.isLiteralChild = isLiteralChildTag(tag)
		if mAttrs, ok := must[tag]; ok && len(mAttrs) > 0 {
			r.mustAttrs = mAttrs
		}
		if m, ok := modifs[tag]; ok && len(m) > 0 {
			r.modifiers = m
		}
	}
	return rules
}

func cloneAndCheckFilter(field string, f Filter) (Filter, error) {
	if f == nil {
		return nil, nil
	}
	out := make(Filter, len(f))
	for tag, attrs := range f {
		if field == "must" && tag == AllTags {
			return nil, fmt.Errorf("policy must: AllTags (%q) is not supported in Must", AllTags)
		}
		if tag != AllTags && strings.ToLower(tag) != tag {
			return nil, fmt.Errorf("policy %s: tag %q must be lowercase", field, tag)
		}
		if attrs == nil {
			out[tag] = nil
			continue
		}
		cloned := make(Attributes, len(attrs))
		for attrName, flt := range attrs {
			if strings.ToLower(attrName) != attrName {
				return nil, fmt.Errorf("policy %s: attribute %q on tag %q must be lowercase", field, attrName, tag)
			}
			if flt == nil {
				return nil, fmt.Errorf("policy %s: nil AttributeFilter for %q.%q (use sanitize.AnyValue to allow any value)", field, tag, attrName)
			}
			cloned[attrName] = flt
		}
		out[tag] = cloned
	}
	return out, nil
}

// Policy is an immutable, compiled policy to sanitize HTML.
//
// Create a Policy via [PolicyBuilder.Build] (or use the zero value &Policy{}
// for a strict deny-all policy). TextNodes and ElementNodes are the only node
// types kept. A Policy is safe for concurrent use by multiple goroutines.
type Policy struct {
	rules     map[TagName]*tagRule
	globAllow Attributes
	globModif []AttributeModifier
	uris      URIs
	fastURIs  fastURIValidator
	style     StyleFilter
	maxDepth  int
}

const (
	maxPooledBufCap  = 1 << 20  // 1 MiB
	maxPreGrowBufCap = 32 << 20 // 32 MiB
)

var bufPool = sync.Pool{
	New: func() any {
		return new(bytes.Buffer)
	},
}

func getBuf() *bytes.Buffer {
	buf := bufPool.Get().(*bytes.Buffer) //nolint: errcheck,forcetypeassert // Guaranteed by New.
	buf.Reset()
	return buf
}

func putBuf(buf *bytes.Buffer) {
	if buf.Cap() > maxPooledBufCap {
		return
	}
	buf.Reset()
	bufPool.Put(buf)
}

// SetAttribute sets or replaces the attribute named key in attrs with val,
// removing any duplicate entries with the same key. If key contains a ":"
// prefix (e.g. "xlink:href"), the portion before ":" is treated as the
// attribute namespace when appending a new attribute.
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
		if getKey(a) == key {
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

// Sanitize applies the policy to HTML read from src and writes the sanitized
// HTML to dst.
//
// An error is returned only when dst is nil or an underlying I/O error occurs
// while reading src or writing dst. Sanitization, parsing, depth-limit, and
// recovered-panic failures fail closed by writing nothing and returning nil;
// use [Policy.SanitizeInspect] to observe those errors. If p or src is nil,
// nothing is written and nil is returned.
func (p *Policy) Sanitize(dst io.Writer, src io.Reader) error {
	return p.SanitizeInspect(dst, src, nil)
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

func inspectorCallbacks(insp *Inspector) (errSink func(string, error), onEvent func(Event)) {
	errSink = nopErrSink
	if insp != nil {
		if insp.OnError != nil {
			errSink = insp.OnError
		}
		onEvent = insp.OnEvent
	}
	return errSink, onEvent
}

// SanitizeInspect is like Sanitize, but accepts an optional [Inspector] to
// observe errors and keep/drop/modify decisions during sanitization.
func (p *Policy) SanitizeInspect(dst io.Writer, src io.Reader, insp *Inspector) error {
	errSink, onEvent := inspectorCallbacks(insp)
	if dst == nil {
		return errors.New("nil destination writer")
	}
	if p == nil {
		errSink("sanitize", errors.New("nil policy"))
		return nil
	}
	if src == nil {
		return nil
	}
	buf := getBuf()
	defer putBuf(buf)
	ok, ioErr := p.sanitizeToBuffer(buf, src, errSink, onEvent)
	if ioErr != nil {
		return ioErr
	}
	if !ok {
		return nil
	}
	_, err := buf.WriteTo(dst)
	return err
}

func (p *Policy) sanitizeToBuffer(buf *bytes.Buffer, src io.Reader, errSink func(msg string, err error), onEvent func(Event)) (ok bool, ioErr error) {
	defer func() {
		if r := recover(); r != nil {
			errSink("panic in sanitize", fmt.Errorf("recovered panic: %v", r))
			ok = false
			ioErr = nil
		}
	}()
	var sizeHint int
	if lr, hasLen := src.(interface{ Len() int }); hasLen {
		sizeHint = lr.Len()
	}
	er := &errReader{r: src}
	fr, err := parseInBody(er)
	if err != nil {
		errSink("parse", err)
		if er.err != nil {
			return false, er.err
		}
		return false, nil
	}
	if err := p.sanitizeDOM(fr, onEvent); err != nil {
		errSink("sanitize", err)
		return false, nil
	}
	if fr.fakeRoot.FirstChild != nil && sizeHint > buf.Cap() {
		// Add 25% headroom for modifier-injected attributes (e.g. rel/target/id
		// prefixes) so large documents avoid a final 2x bytes.Buffer reallocation.
		hint := min(sizeHint+sizeHint/4, maxPreGrowBufCap)
		if hint > buf.Cap() {
			buf.Grow(hint)
		}
	}
	for desc := range fr.fakeRoot.ChildNodes() {
		if err := html.Render(buf, desc); err != nil {
			errSink("render", err)
			return false, nil
		}
	}
	return true, nil
}

// SanitizeBytes is like [Policy.Sanitize], but works on byte slices.
//
// It returns nil if p is nil, in is empty, the sanitized output is empty, or
// sanitization fails closed.
func (p *Policy) SanitizeBytes(in []byte) []byte {
	return p.SanitizeBytesInspect(in, nil)
}

// SanitizeBytesInspect is like [Policy.SanitizeBytes], but accepts an optional
// [Inspector] to observe errors and keep/drop/modify decisions.
func (p *Policy) SanitizeBytesInspect(in []byte, insp *Inspector) []byte {
	errSink, onEvent := inspectorCallbacks(insp)
	if p == nil {
		errSink("sanitize", errors.New("nil policy"))
		return nil
	}
	if len(in) == 0 {
		return nil
	}
	buf := getBuf()
	defer putBuf(buf)
	var r bytes.Reader
	r.Reset(in)
	ok, ioErr := p.sanitizeToBuffer(buf, &r, errSink, onEvent)
	if !ok || ioErr != nil || buf.Len() == 0 {
		return nil
	}
	return bytes.Clone(buf.Bytes())
}

// SanitizeString is like [Policy.Sanitize], but works on strings.
//
// It returns the empty string if p is nil, in is empty, or sanitization fails
// closed.
func (p *Policy) SanitizeString(in string) string {
	return p.SanitizeStringInspect(in, nil)
}

// SanitizeStringInspect is like [Policy.SanitizeString], but accepts an optional
// [Inspector] to observe errors and keep/drop/modify decisions.
func (p *Policy) SanitizeStringInspect(in string, insp *Inspector) string {
	errSink, onEvent := inspectorCallbacks(insp)
	if p == nil {
		errSink("sanitize", errors.New("nil policy"))
		return ""
	}
	if in == "" {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	var r strings.Reader
	r.Reset(in)
	ok, ioErr := p.sanitizeToBuffer(buf, &r, errSink, onEvent)
	if !ok || ioErr != nil {
		return ""
	}
	return buf.String()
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

// attrArena provides chunked backing storage for element attribute slices
// expanded by tag modifiers during a single sanitizeDOM pass, avoiding
// repeated per-element growslice reallocations (e.g. cap 1 -> 2 -> 4 on <a>).
type attrArena struct {
	buf       []html.Attribute
	chunkSize int
}

func (a *attrArena) prepare(attrs []html.Attribute, extra int) (scratch, base []html.Attribute) {
	need := len(attrs) + extra
	if len(a.buf) < need {
		if a.chunkSize == 0 {
			a.chunkSize = 8
		} else if a.chunkSize < 512 {
			a.chunkSize *= 2
		}
		a.buf = make([]html.Attribute, max(need, a.chunkSize))
	}
	base = a.buf
	scratch = base[:len(attrs):len(base)]
	copy(scratch, attrs)
	return scratch, base
}

func (a *attrArena) commit(n *html.Node, orig, base []html.Attribute) {
	cur := n.Attr
	if len(cur) == 0 {
		n.Attr = nil
		return
	}
	if len(cur) <= cap(orig) {
		dst := orig[:len(cur)]
		copy(dst, cur)
		n.Attr = dst
		return
	}
	if len(cur) <= len(base) {
		if &cur[0] != &base[0] {
			copy(base, cur)
		}
		n.Attr = base[:len(cur):len(cur)]
		a.buf = a.buf[len(cur):]
	}
}

func (p *Policy) sanitizeDOM(fr *fragment, onEvent func(Event)) error {
	var removeBuf [32]*html.Node
	remove := removeBuf[:0]
	var attrsArena attrArena
	uris := p.uris
	fastURIs := p.fastURIs
	usingDefaultURIs := uris == nil
	if usingDefaultURIs {
		uris = defaultURIPolicy
		fastURIs = defaultURIPolicy
	}
	maxDepth := p.maxDepth
	if maxDepth <= 0 {
		maxDepth = DefaultMaxDepth
	}
	globAllow := p.globAllow
	globModif := p.globModif

	// Iterative pre-order DFS with a stack-backed initial buffer so small and
	// medium documents avoid slice allocations and deeply nested inputs cannot
	// exhaust the Go call stack.
	var stackBuf [64]depthNode
	stack := stackBuf[:0]
	for c := fr.fakeRoot.LastChild; c != nil; c = c.PrevSibling {
		if c.Type == html.TextNode {
			continue // Text is always safe and leaf-only
		}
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
			if onEvent != nil {
				onEvent(Event{
					Action: ActionDropped,
					Reason: ReasonNonElementNode,
					Tag:    nodeTypeName(n.Type),
				})
			}
			// Remove everything else, including comments.
			remove = append(remove, n)
			for c := n.LastChild; c != nil; c = c.PrevSibling {
				if c.Type == html.TextNode {
					continue
				}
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
		rule := p.rules[tagName]
		if rule != nil && rule.remove {
			if onEvent != nil {
				detail := ""
				if rule.removeReplace != "" {
					detail = fmt.Sprintf("replaced with %q", rule.removeReplace)
				}
				onEvent(Event{
					Action: ActionRemoved,
					Reason: ReasonInRemoveList,
					Tag:    tagName,
					Detail: detail,
				})
			}
			replaceWithText(n, rule.removeReplace)
			continue
		}
		if n.Namespace != "" {
			if onEvent != nil {
				onEvent(Event{
					Action: ActionRemoved,
					Reason: ReasonForeignNamespace,
					Tag:    tagName,
					Detail: "namespace=" + n.Namespace,
				})
			}
			// Drop foreign-content subtrees (e.g. SVG, MathML) completely so
			// foreign elements are never matched against HTML allowlists or
			// promoted into the HTML namespace.
			replaceWithText(n, "")
			continue
		}
		if rule == nil || !rule.allowed {
			if onEvent != nil {
				reason := ReasonTagNotAllowed
				if (rule != nil && rule.isPlaintext) || tagName == "plaintext" {
					reason = ReasonPlaintextUnwrapped
				}
				onEvent(Event{
					Action: ActionUnwrapped,
					Reason: reason,
					Tag:    tagName,
				})
			}
			remove = append(remove, n)
			for c := n.LastChild; c != nil; c = c.PrevSibling {
				if c.Type == html.TextNode {
					continue
				}
				stack = append(stack, depthNode{node: c, depth: cur.depth + 1})
			}
			continue
		}
		if len(n.Attr) > 1 {
			p.dedupeAttributes(n, tagName, onEvent)
		}
		var origAttrs, arenaBase []html.Attribute
		useArena := len(rule.modifiers) > 0 && len(n.Attr) > 0
		if len(globModif) > 0 || len(rule.modifiers) > 0 {
			var preModAttrs []html.Attribute
			if onEvent != nil {
				preModAttrs = slices.Clone(n.Attr)
			}
			if useArena {
				origAttrs = n.Attr
				n.Attr, arenaBase = attrsArena.prepare(origAttrs, len(rule.modifiers))
			}
			applyModifiers(globModif, rule.modifiers, tagName, n)
			if onEvent != nil {
				emitModifierDiff(tagName, preModAttrs, n.Attr, onEvent)
			}
		}
		if p.style != nil && len(n.Attr) > 0 {
			sanitizeStyleAttr(tagName, &n.Attr, p.style, onEvent)
		}
		if len(n.Attr) > 0 {
			p.filterAttributes(n, uris, fastURIs, usingDefaultURIs, tagName, globAllow, rule.allowAttrs, rule.mustAttrs, onEvent)
		}
		if len(rule.mustAttrs) > 0 && !checkMust(rule.mustAttrs, n, tagName, onEvent) {
			if useArena {
				n.Attr = nil
			}
			remove = append(remove, n)
			for c := n.LastChild; c != nil; c = c.PrevSibling {
				if c.Type == html.TextNode {
					continue
				}
				stack = append(stack, depthNode{node: c, depth: cur.depth + 1})
			}
			continue
		}
		if useArena {
			attrsArena.commit(n, origAttrs, arenaBase)
		}
		if onEvent != nil {
			onEvent(Event{
				Action: ActionKept,
				Reason: ReasonAllowed,
				Tag:    tagName,
			})
		}
		if rule.isLiteralChild {
			if onEvent != nil && n.FirstChild != nil {
				onEvent(Event{
					Action: ActionStrippedChildren,
					Reason: ReasonLiteralChildTag,
					Tag:    tagName,
				})
			}
			// html.Render writes TextNode children of these elements literally
			// without escaping; strip all children so raw markup/scripts/styles
			// cannot survive unescaped.
			removeChildren(n)
			continue
		}
		for c := n.LastChild; c != nil; c = c.PrevSibling {
			if c.Type == html.TextNode {
				continue
			}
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

// checkMust verifies that every required attribute in mustAttrs survived
// filterAttributes (which already deduplicated keys and verified each
// attribute's Must filter).
func checkMust(mustAttrs Attributes, n *html.Node, tagName TagName, onEvent func(Event)) bool {
	matched := 0
	for _, attr := range n.Attr {
		if _, ok := mustAttrs[getKey(attr)]; ok {
			matched++
		}
	}
	if matched == len(mustAttrs) {
		return true
	}
	if onEvent != nil {
		present := make(map[string]struct{}, len(n.Attr))
		for _, attr := range n.Attr {
			present[getKey(attr)] = struct{}{}
		}
		missing := make([]string, 0, len(mustAttrs)-matched)
		for k := range mustAttrs {
			if _, ok := present[k]; !ok {
				missing = append(missing, k)
			}
		}
		slices.Sort(missing)
		if len(missing) > 0 {
			onEvent(Event{
				Action: ActionUnwrapped,
				Reason: ReasonMissingMustAttr,
				Tag:    tagName,
				Attr:   missing[0],
				Detail: "missing: " + strings.Join(missing, ", "),
			})
		}
	}
	return false
}

func applyModifiers(globModif, tagModif []AttributeModifier, tagName string, n *html.Node) {
	for _, mod := range globModif {
		if mod == nil {
			continue
		}
		mod(tagName, &n.Attr)
	}
	for _, mod := range tagModif {
		if mod == nil {
			continue
		}
		mod(tagName, &n.Attr)
	}
}

const smallAttrLimit = 16

var seenPool = mpool.New[string, struct{}]()

// dedupeAttributes removes duplicate attributes from n, keeping the first
// occurrence of each attribute key (matching HTML5 parsing semantics).
// It runs before modifiers so modifiers cannot be bypassed by duplicate
// attributes.
func (p *Policy) dedupeAttributes(n *html.Node, tagName TagName, onEvent func(Event)) {
	if len(n.Attr) <= smallAttrLimit {
		out := n.Attr[:0]
		for _, attr := range n.Attr {
			key := getKey(attr)
			dup := false
			for i := range out {
				if getKey(out[i]) == key {
					dup = true
					break
				}
			}
			if dup {
				if onEvent != nil {
					onEvent(Event{
						Action: ActionDropped,
						Reason: ReasonDuplicateAttr,
						Tag:    tagName,
						Attr:   key,
						Value:  attr.Val,
					})
				}
				continue
			}
			out = append(out, attr)
		}
		n.Attr = out
		return
	}

	seen := seenPool.Get()
	defer seenPool.Put(seen)
	out := n.Attr[:0]
	for _, attr := range n.Attr {
		key := getKey(attr)
		if _, ok := seen[key]; ok {
			if onEvent != nil {
				onEvent(Event{
					Action: ActionDropped,
					Reason: ReasonDuplicateAttr,
					Tag:    tagName,
					Attr:   key,
					Value:  attr.Val,
				})
			}
			continue
		}
		seen[key] = struct{}{}
		out = append(out, attr)
	}
	n.Attr = out
}

func (p *Policy) filterAttributes(n *html.Node, uris URIs, fastURIs fastURIValidator, usingDefaultURIs bool, tagName string, globAllow, allowAttrs, mustAttrs Attributes, onEvent func(Event)) {
	checkDupes := len(n.Attr) > 1
	var seen map[string]struct{}
	useMap := len(n.Attr) > smallAttrLimit
	if useMap {
		seen = seenPool.Get()
		defer seenPool.Put(seen)
	}
	// Track seen keys for the small-slice path (including rejected keys so a
	// later duplicate cannot slip through after an earlier attribute was dropped).
	var seenSmallBuf [smallAttrLimit]string
	seenSmall := seenSmallBuf[:0]

	out := n.Attr[:0]
	for _, attr := range n.Attr {
		key := getKey(attr)
		if checkDupes {
			if useMap {
				if _, ok := seen[key]; ok {
					if onEvent != nil {
						onEvent(Event{
							Action: ActionDropped,
							Reason: ReasonDuplicateAttr,
							Tag:    tagName,
							Attr:   key,
							Value:  attr.Val,
						})
					}
					continue
				}
				seen[key] = struct{}{}
			} else {
				if slices.Contains(seenSmall, key) {
					if onEvent != nil {
						onEvent(Event{
							Action: ActionDropped,
							Reason: ReasonDuplicateAttr,
							Tag:    tagName,
							Attr:   key,
							Value:  attr.Val,
						})
					}
					continue
				}
				seenSmall = append(seenSmall, key)
			}
		}

		var uriApplies, uriOK bool
		var uriNilValidator bool
		if fastURIs != nil {
			uriApplies, uriOK = fastURIs.ValidateURI(tagName, key, attr.Val)
		} else {
			v, applies := uris.Validator(tagName, key)
			uriApplies = applies
			if applies {
				if v == nil {
					uriNilValidator = true
				} else {
					uriOK = v(attr.Val)
				}
			}
		}
		if uriApplies && !uriOK {
			if onEvent != nil {
				reason := ReasonURIRejected
				detail := ""
				if usingDefaultURIs {
					reason = ReasonDefaultURIPolicy
					detail = "PolicyBuilder.URIs is nil; set URIs to policies.NewURIs() to allow safe URLs"
				} else if uriNilValidator {
					detail = "URIs.Validator returned nil filter"
				} else if eu, ok := uris.(ExplainingURIs); ok {
					_, _, detail = eu.ExplainURI(tagName, key, attr.Val)
				}
				onEvent(Event{
					Action: ActionDropped,
					Reason: reason,
					Tag:    tagName,
					Attr:   key,
					Value:  attr.Val,
					Detail: detail,
				})
			}
			continue
		}

		aFlt, inAllow := allowAttrs[key]
		mFlt, inMust := mustAttrs[key]
		if inAllow || inMust {
			if inAllow && (aFlt == nil || !aFlt(attr.Val)) {
				if onEvent != nil {
					onEvent(Event{
						Action: ActionDropped,
						Reason: ReasonAttrFilterRejected,
						Tag:    tagName,
						Attr:   key,
						Value:  attr.Val,
						Detail: "rejected by Allow filter",
					})
				}
				continue
			}
			if inMust && (mFlt == nil || !mFlt(attr.Val)) {
				if onEvent != nil {
					onEvent(Event{
						Action: ActionDropped,
						Reason: ReasonAttrFilterRejected,
						Tag:    tagName,
						Attr:   key,
						Value:  attr.Val,
						Detail: "rejected by Must filter",
					})
				}
				continue
			}
			if onEvent != nil {
				reason := ReasonAllowedByTag
				if !inAllow {
					reason = ReasonAllowedByMust
				}
				onEvent(Event{
					Action: ActionKept,
					Reason: reason,
					Tag:    tagName,
					Attr:   key,
					Value:  attr.Val,
				})
			}
			out = append(out, attr)
			continue
		}
		if gFlt, inGlob := globAllow[key]; inGlob {
			if gFlt != nil && gFlt(attr.Val) {
				if onEvent != nil {
					onEvent(Event{
						Action: ActionKept,
						Reason: ReasonAllowedByAllTags,
						Tag:    tagName,
						Attr:   key,
						Value:  attr.Val,
					})
				}
				out = append(out, attr)
				continue
			}
			if onEvent != nil {
				onEvent(Event{
					Action: ActionDropped,
					Reason: ReasonAttrFilterRejected,
					Tag:    tagName,
					Attr:   key,
					Value:  attr.Val,
					Detail: "rejected by AllTags filter",
				})
			}
			continue
		}
		if p.style != nil && attr.Namespace == "" && attr.Key == "style" {
			if onEvent != nil {
				onEvent(Event{
					Action: ActionKept,
					Reason: ReasonAllowedByStyle,
					Tag:    tagName,
					Attr:   key,
					Value:  attr.Val,
				})
			}
			out = append(out, attr)
			continue
		}
		if onEvent != nil {
			onEvent(Event{
				Action: ActionDropped,
				Reason: ReasonAttrNotAllowed,
				Tag:    tagName,
				Attr:   key,
				Value:  attr.Val,
			})
		}
	}
	n.Attr = out
}

func getKey(attr html.Attribute) string {
	key := attr.Key
	if attr.Namespace != "" {
		return attr.Namespace + ":" + attr.Key
	}
	return key
}

// Add merges all tags and attributes from other into f, overwriting colliding
// attribute entries with those from other while preserving sibling attributes.
// If other maps a tag to [NoAttributes] (or an empty map), any existing
// attributes configured for that tag in f are preserved.
func (f *Filter) Add(other Filter) {
	if f == nil || len(other) == 0 {
		return
	}
	if *f == nil {
		*f = make(Filter, len(other))
	}
	for tag, otherAttrs := range other {
		existing, exists := (*f)[tag]
		if !exists {
			(*f)[tag] = maps.Clone(otherAttrs)
			continue
		}
		if len(otherAttrs) == 0 {
			continue
		}
		if existing == nil {
			existing = make(Attributes, len(otherAttrs))
			(*f)[tag] = existing
		}
		maps.Copy(existing, otherAttrs)
	}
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
