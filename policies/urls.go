package policies

import (
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"math"
	"net/url"
	"strings"
	"unicode"

	"github.com/empijei/go-html-sanitizer/internal/uriattrs"
	"github.com/empijei/go-html-sanitizer/match"
	"github.com/empijei/go-html-sanitizer/sanitize"
)

// URIs is a [sanitize.URIs] policy that validates URL and srcset/imagesrcset
// attributes against allowed schemes and structural rules.
//
// In addition to [URIs.AllowSchemes], URIs enforces built-in safety checks:
//   - "http" and "https" URLs must include a non-empty hostname and no userinfo.
//   - "data" URIs are permitted only on image and srcset attributes.
//   - "mailto" URIs are permitted only on external navigational attributes.
//   - Protocol-relative URLs ("//..."), non-canonical URLs, and whitespace-padded
//     URLs are rejected.
//   - Dangerous attributes such as xml:base, iframe.srcdoc, meta.content, and
//     param.value are always blocked.
//
// Security note: BlockRelative defaults to false. Note that crossorigin="anonymous"
// uses Fetch credentials mode "same-origin", meaning browsers still send cookies
// to same-origin relative URLs (e.g. <img src="/logout">). Set BlockRelative to
// true (and validate hosts in AllowSchemes) if your application has GET endpoints
// with side effects on the same origin.
type URIs struct {
	// AllowSchemes maps lowercase URI scheme names to an optional validator.
	// A nil validator allows any structurally valid URL with that scheme.
	//
	// By default, [NewURIs] allows "https", "mailto", and base64 raster image
	// "data" URIs; "http" is not enabled by default.
	AllowSchemes map[string]func(u *url.URL) (valid bool)
	// BlockRelative rejects relative URLs (such as "/path" or "#anchor") when true.
	// Protocol-relative URLs ("//host/path") are always rejected regardless of
	// BlockRelative.
	BlockRelative bool
	// TODO src rewriters
}

var (
	_ sanitize.CloneableURIs  = (*URIs)(nil)
	_ sanitize.ExplainingURIs = (*URIs)(nil)
	_ sanitize.ValidatingURIs = (*URIs)(nil)
)

// NewURIs returns a new [URIs] policy configured with safe defaults:
//   - "https" (any valid host, no userinfo)
//   - "mailto" (on external navigational attributes such as a.href)
//   - "data" (valid base64 image/gif, image/jpeg, image/png, and image/webp on
//     image and srcset attributes only)
//   - Relative URLs allowed (BlockRelative: false)
//
// Plain "http" URLs are blocked by default; add AllowSchemes["http"] = nil (or
// a host validator) if you need to permit them.
func NewURIs() *URIs {
	return &URIs{
		AllowSchemes: map[string]func(u *url.URL) (valid bool){
			"https":  nil,
			"mailto": nil,
			"data":   filterDataURIs,
		},
	}
}

// Clone returns a deep copy of u so callers can mutate the clone independently.
func (u *URIs) Clone() *URIs {
	if u == nil {
		return nil
	}
	return &URIs{
		AllowSchemes:  maps.Clone(u.AllowSchemes),
		BlockRelative: u.BlockRelative,
	}
}

// CloneURIs implements [sanitize.CloneableURIs].
func (u *URIs) CloneURIs() sanitize.URIs {
	if u == nil {
		return nil
	}
	return u.Clone()
}

// ValidateURIs implements [sanitize.ValidatingURIs], rejecting empty or
// non-lowercase scheme keys in AllowSchemes so misconfigured scheme validators
// never silently fail open.
func (u *URIs) ValidateURIs() error {
	if u == nil {
		return nil
	}
	for scheme := range u.AllowSchemes {
		if scheme == "" {
			return errors.New("AllowSchemes contains empty scheme")
		}
		if strings.ToLower(scheme) != scheme {
			return fmt.Errorf("AllowSchemes: scheme %q must be lowercase", scheme)
		}
	}
	return nil
}

// ValidateURI validates a single attribute value directly without allocating a
// closure, used as a fast path by [sanitize.Policy].
func (u *URIs) ValidateURI(tag sanitize.TagName, attr sanitize.AttributeName, raw string) (applies bool, ok bool) {
	v, exists := uriattrs.Lookup(tag, attr)
	if !exists {
		return false, true
	}
	if attr == "xml:base" {
		return true, false
	}
	if u == nil {
		return true, false
	}
	switch v {
	case uriattrs.Blocked:
		return true, false
	case uriattrs.External, uriattrs.Resource, uriattrs.ImageResource, uriattrs.Fragment:
		return true, u.validForType(raw, v)
	case uriattrs.ResourceSet:
		return true, u.validSet(raw)
	}
	return true, false
}

// Validator implements [sanitize.URIs].
func (u *URIs) Validator(tag sanitize.TagName, attr sanitize.AttributeName) (validator sanitize.AttributeFilter, applies bool) {
	v, ok := uriattrs.Lookup(tag, attr)
	if !ok {
		return nil, false
	}
	if attr == "xml:base" || u == nil {
		return func(string) bool { return false }, true
	}
	switch v {
	case uriattrs.Blocked:
		return func(string) bool { return false }, true
	case uriattrs.External, uriattrs.Resource, uriattrs.ImageResource, uriattrs.Fragment:
		return func(raw string) bool { return u.validForType(raw, v) }, true
	case uriattrs.ResourceSet:
		return u.validSet, true
	}
	// Should not happen
	return func(string) bool { return false }, true
}

// ExplainURI implements [sanitize.ExplainingURIs], returning a human-readable
// explanation when a URI or srcset attribute is rejected. It is only called
// when [sanitize.Inspector.OnEvent] is enabled.
func (u *URIs) ExplainURI(tag sanitize.TagName, attr sanitize.AttributeName, raw string) (applies bool, ok bool, reason string) {
	v, exists := uriattrs.Lookup(tag, attr)
	if !exists {
		return false, true, ""
	}
	if attr == "xml:base" {
		return true, false, "xml:base attribute is always blocked"
	}
	if u == nil {
		return true, false, "nil URIs policy"
	}
	switch v {
	case uriattrs.Blocked:
		return true, false, fmt.Sprintf("%s.%s attribute is always blocked", tag, attr)
	case uriattrs.External, uriattrs.Resource, uriattrs.ImageResource, uriattrs.Fragment:
		valid, msg := u.explainForType(raw, v)
		return true, valid, msg
	case uriattrs.ResourceSet:
		valid, msg := u.explainSet(raw)
		return true, valid, msg
	}
	return true, false, "unsupported URI attribute type"
}

func (u *URIs) explainForType(rawurl string, kind uriattrs.Kind) (bool, string) {
	if u == nil {
		return false, "nil URIs policy"
	}
	if rawurl == "" {
		return false, "empty URL"
	}
	if containsWhiteSpace(rawurl) {
		if !strings.HasPrefix(rawurl, `data:`) {
			return false, "whitespace not allowed in URL"
		}
		if rawurl != strings.TrimSpace(rawurl) {
			return false, "leading or trailing whitespace not allowed"
		}
		rawurl = stripNewLines(rawurl)
	}
	pu, err := url.Parse(rawurl)
	if err != nil {
		return false, "invalid URL syntax: " + err.Error()
	}
	if pu.String() != rawurl {
		return false, "URL is not in canonical form (contains unescaped characters or non-lowercase scheme)"
	}
	if kind == uriattrs.Fragment {
		if pu.Scheme == "" && pu.Host == "" && pu.Path == "" && !pu.ForceQuery && pu.RawQuery == "" && pu.Fragment != "" {
			return true, ""
		}
		return false, "usemap must be a same-document #fragment reference"
	}
	if pu.Scheme == "" {
		if pu.Host != "" || strings.HasPrefix(rawurl, "//") {
			return false, "protocol-relative URLs are not allowed"
		}
		if u.BlockRelative {
			return false, "relative URLs are blocked by policy"
		}
		return true, ""
	}
	switch pu.Scheme {
	case "http", "https":
		if pu.Opaque != "" {
			return false, fmt.Sprintf("%s URL must include authority (//host)", pu.Scheme)
		}
		if pu.Hostname() == "" {
			return false, fmt.Sprintf("%s URL is missing hostname", pu.Scheme)
		}
		if pu.User != nil {
			return false, "userinfo credentials are not allowed in URL"
		}
	case "data":
		if kind != uriattrs.ImageResource && kind != uriattrs.ResourceSet {
			return false, "data: URIs are only allowed on image attributes"
		}
	case "mailto":
		if kind != uriattrs.External {
			return false, "mailto: URIs are only allowed on external navigational attributes"
		}
	}
	check, ok := u.AllowSchemes[pu.Scheme]
	if !ok {
		return false, fmt.Sprintf("scheme %q is not allowed", pu.Scheme)
	}
	if check == nil {
		return true, ""
	}
	if !check(pu) {
		if pu.Scheme == "data" {
			return false, explainDataURI(pu)
		}
		return false, fmt.Sprintf("rejected by %q scheme validator", pu.Scheme)
	}
	return true, ""
}

func explainDataURI(u *url.URL) string {
	if u.ForceQuery || u.RawQuery != "" || u.Fragment != "" {
		return "query and fragment components are not allowed in data: URIs"
	}
	meta, payload, ok := strings.Cut(u.Opaque, ",")
	if !ok {
		return "data: URI missing comma separator"
	}
	switch meta {
	case "image/gif;base64", "image/jpeg;base64", "image/png;base64", "image/webp;base64":
	default:
		return fmt.Sprintf("unsupported data: URI media type %q", meta)
	}
	var sb strings.Builder
	sb.Grow(len(payload))
	for i := 0; i < len(payload); i++ {
		if !isASCIIWhitespace(payload[i]) {
			sb.WriteByte(payload[i])
		}
	}
	cleaned := sb.String()
	if cleaned == "" {
		return "empty data: URI payload"
	}
	if _, err := base64.StdEncoding.DecodeString(cleaned); err != nil {
		return "invalid base64 data: URI payload"
	}
	return "rejected by data: URI validator"
}

func (u *URIs) explainSet(attrVal string) (bool, string) {
	if u == nil {
		return false, "nil URIs policy"
	}
	s := attrVal
	count := 0
	for {
		s = trimASCIIWhitespaceLeft(s)
		if s == "" {
			if count == 0 {
				return false, "empty srcset"
			}
			return true, ""
		}
		if s[0] == ',' {
			return false, "stray leading or consecutive comma in srcset"
		}
		end := indexASCIIWhitespace(s)
		var urlPart string
		if end < 0 {
			urlPart = s
			s = ""
		} else {
			urlPart = s[:end]
			s = s[end:]
		}
		if strings.HasSuffix(urlPart, ",") {
			urlPart = strings.TrimSuffix(urlPart, ",")
			if urlPart == "" || strings.HasSuffix(urlPart, ",") {
				return false, "empty candidate or consecutive commas in srcset"
			}
			if ok, reason := u.explainForType(urlPart, uriattrs.ResourceSet); !ok {
				return false, fmt.Sprintf("srcset candidate %q: %s", urlPart, reason)
			}
			count++
			if trimASCIIWhitespaceLeft(s) == "" {
				return false, "trailing comma with no candidate in srcset"
			}
			continue
		}
		if ok, reason := u.explainForType(urlPart, uriattrs.ResourceSet); !ok {
			return false, fmt.Sprintf("srcset candidate %q: %s", urlPart, reason)
		}
		count++
		s = trimASCIIWhitespaceLeft(s)
		if s == "" {
			return true, ""
		}
		commaIdx := strings.IndexByte(s, ',')
		var desc string
		if commaIdx < 0 {
			desc = trimASCIIWhitespace(s)
			s = ""
		} else {
			desc = trimASCIIWhitespace(s[:commaIdx])
			s = s[commaIdx+1:]
			if trimASCIIWhitespaceLeft(s) == "" {
				return false, "trailing comma with no candidate in srcset"
			}
		}
		if desc != "" && !matchWidthOrDensityDescriptor(desc) {
			return false, fmt.Sprintf("invalid srcset descriptor %q", desc)
		}
	}
}

func (u *URIs) valid(rawurl string) bool {
	return u.validForType(rawurl, uriattrs.ImageResource)
}

// safePathTable marks ASCII bytes that net/url.URL.String never escapes in paths.
var safePathTable = func() [128]bool {
	var t [128]bool
	for c := 'a'; c <= 'z'; c++ {
		t[c] = true
	}
	for c := 'A'; c <= 'Z'; c++ {
		t[c] = true
	}
	for c := '0'; c <= '9'; c++ {
		t[c] = true
	}
	for _, c := range []byte("-._~/$&'()*+,;=:@!") {
		t[c] = true
	}
	return t
}()

// safeHostTable marks ASCII bytes valid in a simple DNS hostname.
var safeHostTable = func() [128]bool {
	var t [128]bool
	for c := 'a'; c <= 'z'; c++ {
		t[c] = true
	}
	for c := 'A'; c <= 'Z'; c++ {
		t[c] = true
	}
	for c := '0'; c <= '9'; c++ {
		t[c] = true
	}
	t['-'] = true
	t['.'] = true
	return t
}()

func isSafePathOrFrag(s string, allowQuestion bool) bool {
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b >= 128 {
			return false
		}
		if !safePathTable[b] && (!allowQuestion || b != '?') {
			return false
		}
	}
	return true
}

// isSimpleAuthorityURL reports whether tail (starting at "://") is a canonical
// ://host[:port][/path][?query][#frag] suffix that net/url.Parse would accept
// with identical String(), non-empty hostname, and nil User — allowing
// zero-allocation validation for common http/https links.
func isSimpleAuthorityURL(tail string) bool {
	rest, ok := strings.CutPrefix(tail, "://")
	if !ok || len(rest) == 0 {
		return false
	}
	// Scan host[:port] up to '/', '?', '#', or end.
	i := 0
	hostLen := 0
	portLen := 0
	inPort := false
	for i < len(rest) {
		b := rest[i]
		if b == '/' || b == '?' || b == '#' {
			break
		}
		if b == ':' {
			if inPort || hostLen == 0 {
				return false
			}
			inPort = true
			i++
			continue
		}
		if inPort {
			if b < '0' || b > '9' {
				return false
			}
			portLen++
		} else {
			if b >= 128 || !safeHostTable[b] {
				return false
			}
			hostLen++
		}
		i++
	}
	if hostLen == 0 || (inPort && portLen == 0) {
		return false
	}
	tail = rest[i:]
	if len(tail) == 0 {
		return true
	}
	// Check path (if any) before '?' or '#'.
	if tail[0] == '/' {
		j := 0
		for j < len(tail) && tail[j] != '?' && tail[j] != '#' {
			b := tail[j]
			if b >= 128 || !safePathTable[b] {
				return false
			}
			j++
		}
		tail = tail[j:]
	}
	// Check query (if any) before '#'.
	if len(tail) > 0 && tail[0] == '?' {
		j := 1
		for j < len(tail) && tail[j] != '#' {
			b := tail[j]
			if b >= 128 || (!safePathTable[b] && b != '?') {
				return false
			}
			j++
		}
		tail = tail[j:]
	}
	// Check fragment (if any); empty "#" is not preserved by url.URL.String().
	if len(tail) > 0 && tail[0] == '#' {
		return len(tail) > 1 && isSafePathOrFrag(tail[1:], true)
	}
	return len(tail) == 0
}

// scanLowerScheme extracts a lowercase RFC 3986 scheme prefix ("[a-z][a-z0-9+.-]*:")
// if present at the start of rawurl. Returns ("", false) if no such prefix exists.
func scanLowerScheme(rawurl string) (scheme string, ok bool) {
	if len(rawurl) < 2 || rawurl[0] < 'a' || rawurl[0] > 'z' {
		return "", false
	}
	for i := 1; i < len(rawurl); i++ {
		b := rawurl[i]
		if b == ':' {
			return rawurl[:i], true
		}
		if (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '+' || b == '-' || b == '.' {
			continue
		}
		return "", false
	}
	return "", false
}

func (u *URIs) validForType(rawurl string, kind uriattrs.Kind) bool {
	if u == nil || rawurl == "" {
		return false
	}
	if kind == uriattrs.Fragment {
		if rawurl[0] != '#' || len(rawurl) == 1 {
			return false
		}
		if isSafePathOrFrag(rawurl[1:], true) {
			return true
		}
		if containsWhiteSpace(rawurl) {
			return false
		}
		pu, err := url.Parse(rawurl)
		return err == nil && pu.String() == rawurl &&
			pu.Scheme == "" && pu.Host == "" && pu.Path == "" &&
			!pu.ForceQuery && pu.RawQuery == "" && pu.Fragment != ""
	}
	// Zero-allocation fast paths for the most common URL shapes:
	// fragments (#...), root-relative paths (/... not //...), disallowed
	// lowercase schemes (e.g. http://, javascript:), and simple http/https URLs.
	switch rawurl[0] {
	case '#':
		if len(rawurl) > 1 && isSafePathOrFrag(rawurl[1:], true) {
			return !u.BlockRelative
		}
	case '/':
		if (len(rawurl) == 1 || rawurl[1] != '/') && isSafePathOrFrag(rawurl[1:], false) {
			return !u.BlockRelative
		}
	default:
		if scheme, hasScheme := scanLowerScheme(rawurl); hasScheme {
			check, allowed := u.AllowSchemes[scheme]
			if !allowed {
				return false
			}
			if (scheme == "https" || scheme == "http") && check == nil && isSimpleAuthorityURL(rawurl[len(scheme):]) {
				return true
			}
		} else if isSafePathOrFrag(rawurl, false) && !strings.ContainsRune(rawurl, ':') {
			return !u.BlockRelative
		}
	}
	if containsWhiteSpace(rawurl) {
		// URLs cannot contain whitespace, unless it is a data-uri
		if !strings.HasPrefix(rawurl, `data:`) {
			return false
		}
		// Reject leading or trailing whitespace even on data-uris.
		if rawurl != strings.TrimSpace(rawurl) {
			return false
		}
		rawurl = stripNewLines(rawurl)
	}
	pu, err := url.Parse(rawurl)
	if err != nil {
		return false
	}
	if pu.String() != rawurl {
		return false
	}
	if pu.Scheme == "" {
		// Reject protocol-relative URLs (e.g. "//example.com/path") so they
		// cannot bypass AllowSchemes host/scheme checks or target hardening.
		if pu.Host != "" || strings.HasPrefix(rawurl, "//") {
			return false
		}
		return !u.BlockRelative
	}
	// Restrict scheme applicability and structure:
	//   - http:/https: must have an explicit authority host (not opaque "https:foo"
	//     or empty "https://") and no embedded userinfo credentials.
	//   - data: URIs are only allowed on image resource attributes.
	//   - mailto: URIs are only allowed on external navigational attributes.
	switch pu.Scheme {
	case "http", "https":
		if pu.Opaque != "" || pu.Hostname() == "" || pu.User != nil {
			return false
		}
	case "data":
		if kind != uriattrs.ImageResource && kind != uriattrs.ResourceSet {
			return false
		}
	case "mailto":
		if kind != uriattrs.External {
			return false
		}
	}
	check, ok := u.AllowSchemes[pu.Scheme]
	if check == nil {
		return ok
	}
	return check(pu)
}

// validSet validates an HTML srcset/imagesrcset attribute following the WHATWG
// image candidate string parsing rules (https://html.spec.whatwg.org/#parsing-a-srcset-attribute).
func (u *URIs) validSet(attrVal string) (keep bool) {
	if u == nil {
		return false
	}
	s := attrVal
	count := 0
	for {
		s = trimASCIIWhitespaceLeft(s)
		if s == "" {
			return count > 0
		}
		// Reject stray leading or consecutive commas.
		if s[0] == ',' {
			return false
		}
		// Read URL up to next ASCII whitespace.
		end := indexASCIIWhitespace(s)
		var urlPart string
		if end < 0 {
			urlPart = s
			s = ""
		} else {
			urlPart = s[:end]
			s = s[end:]
		}

		// If the URL ends with a comma, there is no descriptor for this candidate.
		if strings.HasSuffix(urlPart, ",") {
			urlPart = strings.TrimSuffix(urlPart, ",")
			// Reject trailing double commas or empty URL.
			if urlPart == "" || strings.HasSuffix(urlPart, ",") {
				return false
			}
			if !u.validForType(urlPart, uriattrs.ResourceSet) {
				return false
			}
			count++
			// A trailing comma must be followed by another candidate.
			if trimASCIIWhitespaceLeft(s) == "" {
				return false
			}
			continue
		}

		if !u.validForType(urlPart, uriattrs.ResourceSet) {
			return false
		}
		count++

		s = trimASCIIWhitespaceLeft(s)
		if s == "" {
			return true
		}

		// Parse optional descriptor up to next comma or EOF.
		commaIdx := strings.IndexByte(s, ',')
		var desc string
		if commaIdx < 0 {
			desc = trimASCIIWhitespace(s)
			s = ""
		} else {
			desc = trimASCIIWhitespace(s[:commaIdx])
			s = s[commaIdx+1:]
			// Trailing comma with no subsequent candidate is rejected.
			if trimASCIIWhitespaceLeft(s) == "" {
				return false
			}
		}
		if desc != "" && !matchWidthOrDensityDescriptor(desc) {
			return false
		}
	}
}

func isASCIIWhitespace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\f' || b == '\r'
}

func trimASCIIWhitespaceLeft(s string) string {
	i := 0
	for i < len(s) && isASCIIWhitespace(s[i]) {
		i++
	}
	return s[i:]
}

func trimASCIIWhitespace(s string) string {
	s = trimASCIIWhitespaceLeft(s)
	j := len(s)
	for j > 0 && isASCIIWhitespace(s[j-1]) {
		j--
	}
	return s[:j]
}

func indexASCIIWhitespace(s string) int {
	for i := 0; i < len(s); i++ {
		if isASCIIWhitespace(s[i]) {
			return i
		}
	}
	return -1
}

var matchWidthOrDensityDescriptor = match.Or(
	match.Combine(match.NonNegativeIntBetween(1, math.MaxInt64),
		match.Exact("w")),
	match.Combine(match.NonNegativeFloatBetween(math.SmallestNonzeroFloat64, math.MaxFloat64),
		match.Exact("x")),
).Matcher()

func stripNewLines(s string) string {
	var sb strings.Builder
	for _, r := range s {
		switch r {
		case '\n', '\r':
			continue
		}
		sb.WriteRune(r)
	}
	return sb.String()
}

func containsWhiteSpace(s string) bool {
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b >= 0x80 {
			for _, r := range s[i:] {
				if unicode.IsSpace(r) {
					return true
				}
			}
			return false
		}
		if b == ' ' || (b >= '\t' && b <= '\r') {
			return true
		}
	}
	return false
}

func filterDataURIs(u *url.URL) (valid bool) {
	// Reject query/fragment components: url.Parse splits "?" into RawQuery
	// (or sets ForceQuery for a trailing bare "?"), whereas browsers treat "?"
	// as part of the data: payload.
	if u.ForceQuery || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	meta, payload, ok := strings.Cut(u.Opaque, ",")
	if !ok {
		return false
	}
	switch meta {
	case "image/gif;base64", "image/jpeg;base64", "image/png;base64", "image/webp;base64":
	default:
		return false
	}
	// Strip ASCII whitespace (permitted inside multiline base64 data URIs)
	// and verify the payload is valid standard base64.
	var sb strings.Builder
	sb.Grow(len(payload))
	for i := 0; i < len(payload); i++ {
		b := payload[i]
		if isASCIIWhitespace(b) {
			continue
		}
		sb.WriteByte(b)
	}
	cleaned := sb.String()
	if cleaned == "" {
		return false
	}
	_, err := base64.StdEncoding.DecodeString(cleaned)
	return err == nil
}
