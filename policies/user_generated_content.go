// Package policies contains pre-built policy builders, ready to customize and
// build into safe HTML sanitizers.
//
// The simplest way to get started is to build [UserGeneratedContent], or start
// a custom policy from [Base].
package policies

import (
	"maps"

	"github.com/empijei/go-html-sanitizer/match"
	"github.com/empijei/go-html-sanitizer/match/attr"
	"github.com/empijei/go-html-sanitizer/sanitize"
)

var (
	double  = match.Float().Matcher()
	integer = match.Integer().Matcher()
	colSpan = match.NonNegativeIntBetween(0, 1000).Matcher()
	rowSpan = match.NonNegativeIntBetween(0, 65534).Matcher()
	colGrp  = match.NonNegativeIntBetween(1, 1000).Matcher()
	anon    = match.Exact("anonymous").Matcher()
	blank   = match.Exact("_blank").Matcher()
)

// Base returns a minimal [sanitize.PolicyBuilder] pre-configured with safe
// defaults for custom policies: an empty tag allowlist, [NewURIs], and
// [DefaultRemove] (discarding dangerous or non-visual subtrees such as <script>,
// <style>, <template>, and foreign namespaces).
func Base() *sanitize.PolicyBuilder {
	return &sanitize.PolicyBuilder{
		Allow:            sanitize.Filter{},
		Must:             sanitize.Filter{},
		URIs:             NewURIs(),
		ModifyAttributes: sanitize.Modifier{},
		Remove:           DefaultRemove(),
	}
}

// UserGeneratedContent returns a [sanitize.PolicyBuilder] suited for user
// generated content. Call Build on the returned builder to obtain an immutable,
// concurrency-safe [sanitize.Policy].
//
// By default it:
//   - Allows common phrasing and text styling elements, lists ([AllowLists]),
//     links, images ([AllowImages]), tables ([AllowTables]), and basic global
//     attributes ([AllowGlobalStandard]).
//   - Discards dangerous or non-visual subtrees via [DefaultRemove] (scripts,
//     styles, iframes, objects, templates, SVG/MathML, etc.).
//   - Blocks inline "style" attributes (PolicyBuilder.Style is nil).
//   - Validates URIs via [NewURIs] (allowing https, mailto, base64 raster image
//     data: URIs, and relative URLs; blocking http:// and javascript:).
//   - Requires href on <a>, src on <img>, cite on <blockquote>/<q>, and name on
//     <map>, unwrapping those elements if the required attribute is missing or
//     stripped.
//   - Applies security modifiers: [AddAttributeCrossOrigin] (crossorigin="anonymous"),
//     [AddAttributeRel] (rel="nofollow noreferrer ugc"), [AddAttributeTarget]
//     (target="_blank" on external links), and [PrefixIDs] ("user-content-").
func UserGeneratedContent() *sanitize.PolicyBuilder {
	b := Base()
	b.Allow = sanitize.Filter{
		"a": {
			"href":   sanitize.AnyValue,
			"rel":    attr.Rel,
			"target": blank,
		},
		"abbr":    sanitize.NoAttributes,
		"acronym": sanitize.NoAttributes,
		"area": {
			"alt":    attr.FreeText,
			"coords": attr.Coords,
			"href":   sanitize.AnyValue,
			"rel":    attr.Rel,
			"shape":  attr.Shapes,
			"target": blank,
		},
		"article":    sanitize.NoAttributes,
		"aside":      sanitize.NoAttributes,
		"b":          sanitize.NoAttributes,
		"bdi":        {"dir": attr.Dir},
		"bdo":        {"dir": attr.Dir},
		"blockquote": {"cite": sanitize.AnyValue},
		"br":         sanitize.NoAttributes,
		"cite":       sanitize.NoAttributes,
		"code":       sanitize.NoAttributes,
		"del": {
			"cite":     sanitize.AnyValue,
			"datetime": attr.TimeISO8601,
		},
		"details":    {"open": attr.Open},
		"dfn":        sanitize.NoAttributes,
		"div":        sanitize.NoAttributes,
		"em":         sanitize.NoAttributes,
		"figcaption": sanitize.NoAttributes,
		"figure":     sanitize.NoAttributes,
		"h1":         sanitize.NoAttributes,
		"h2":         sanitize.NoAttributes,
		"h3":         sanitize.NoAttributes,
		"h4":         sanitize.NoAttributes,
		"h5":         sanitize.NoAttributes,
		"h6":         sanitize.NoAttributes,
		"hgroup":     sanitize.NoAttributes,
		"hr":         sanitize.NoAttributes,
		"i":          sanitize.NoAttributes,
		"ins": {
			"cite":     sanitize.AnyValue,
			"datetime": attr.TimeISO8601,
		},
		"map":  {"name": attr.Name},
		"mark": sanitize.NoAttributes,
		"meter": {
			"value":   double,
			"min":     double,
			"max":     double,
			"low":     double,
			"high":    double,
			"optimum": double,
		},
		"p":   sanitize.NoAttributes,
		"pre": sanitize.NoAttributes,
		"progress": {
			"value": double,
			"max":   double,
		},
		"q":       {"cite": sanitize.AnyValue},
		"rp":      sanitize.NoAttributes,
		"rt":      sanitize.NoAttributes,
		"ruby":    sanitize.NoAttributes,
		"s":       sanitize.NoAttributes,
		"samp":    sanitize.NoAttributes,
		"section": sanitize.NoAttributes,
		"small":   sanitize.NoAttributes,
		"span":    sanitize.NoAttributes,
		"strike":  sanitize.NoAttributes,
		"strong":  sanitize.NoAttributes,
		"sub":     sanitize.NoAttributes,
		"summary": sanitize.NoAttributes,
		"sup":     sanitize.NoAttributes,
		"time":    {"datetime": attr.TimeISO8601},
		"tt":      sanitize.NoAttributes,
		"u":       sanitize.NoAttributes,
		"var":     sanitize.NoAttributes,
		"wbr":     sanitize.NoAttributes,
	}
	b.Must = sanitize.Filter{
		"a":          {"href": sanitize.AnyValue},
		"blockquote": {"cite": sanitize.AnyValue},
		"map":        {"name": attr.Name},
		"q":          {"cite": sanitize.AnyValue},
		"img":        {"src": sanitize.AnyValue},
	}

	maps.Copy(b.Allow, AllowLists())
	maps.Copy(b.Allow, AllowImages())
	maps.Copy(b.Allow, AllowTables())
	maps.Copy(b.Allow, AllowGlobalStandard())

	AddAttributeCrossOrigin(b)
	AddAttributeRel(b)
	AddAttributeTarget(b)
	PrefixIDs(b, DefaultIDPrefix)

	return b
}

// DefaultRemove returns a fresh map of dangerous or non-visual HTML and foreign
// elements whose subtrees should be completely discarded rather than unwrapped.
func DefaultRemove() map[sanitize.TagName]string {
	return map[sanitize.TagName]string{
		"applet":    "",
		"embed":     "",
		"iframe":    "",
		"math":      "",
		"noembed":   "",
		"noframes":  "",
		"noscript":  "",
		"object":    "",
		"plaintext": "",
		"script":    "",
		"style":     "",
		"svg":       "",
		"template":  "",
		"textarea":  "",
		"title":     "",
		"xmp":       "",
	}
}

// AllowLists returns a fresh filter to copy into a builder's Allow map to enable lists.
func AllowLists() sanitize.Filter {
	return sanitize.Filter{
		"ol": {"type": attr.ListType},
		"ul": {"type": attr.ListType},
		"li": {"type": attr.ListType, "value": integer},
		"dl": sanitize.NoAttributes,
		"dt": sanitize.NoAttributes,
		"dd": sanitize.NoAttributes,
	}
}

// AllowImages returns a fresh filter to copy into a builder's Allow map to enable images.
func AllowImages() sanitize.Filter {
	return sanitize.Filter{
		"img": {
			"align":       attr.ImgAlign,
			"usemap":      attr.UseMap,
			"alt":         attr.FreeText,
			"src":         sanitize.AnyValue,
			"height":      attr.NumberOrPercent,
			"width":       attr.NumberOrPercent,
			"crossorigin": anon,
		},
	}
}

// AllowTables returns a fresh filter to copy into a builder's Allow map to enable tables.
func AllowTables() sanitize.Filter {
	return sanitize.Filter{
		"caption": sanitize.NoAttributes,
		"col": {
			"align":  attr.CellAlign,
			"height": attr.NumberOrPercent,
			"width":  attr.NumberOrPercent,
			"span":   colGrp,
			"valign": attr.CellVerticalAlign,
		},
		"colgroup": {
			"align":  attr.CellAlign,
			"height": attr.NumberOrPercent,
			"width":  attr.NumberOrPercent,
			"span":   colGrp,
			"valign": attr.CellVerticalAlign,
		},
		"table": {
			"height":  attr.NumberOrPercent,
			"width":   attr.NumberOrPercent,
			"summary": attr.FreeText,
		},
		"tbody": {
			"align":  attr.CellAlign,
			"valign": attr.CellVerticalAlign,
		},
		"td": {
			"abbr":    attr.FreeText,
			"align":   attr.CellAlign,
			"colspan": colSpan,
			"headers": attr.SpaceSeparatedTokens,
			"height":  attr.NumberOrPercent,
			"nowrap":  attr.NoWrap,
			"rowspan": rowSpan,
			"valign":  attr.CellVerticalAlign,
			"width":   attr.NumberOrPercent,
		},
		"tfoot": {
			"align":  attr.CellAlign,
			"valign": attr.CellVerticalAlign,
		},
		"th": {
			"abbr":    attr.FreeText,
			"align":   attr.CellAlign,
			"colspan": colSpan,
			"headers": attr.SpaceSeparatedTokens,
			"height":  attr.NumberOrPercent,
			"nowrap":  attr.NoWrap,
			"rowspan": rowSpan,
			"scope":   attr.THScope,
			"valign":  attr.CellVerticalAlign,
			"width":   attr.NumberOrPercent,
		},
		"thead": {
			"align":  attr.CellAlign,
			"valign": attr.CellVerticalAlign,
		},
		"tr": {
			"align":  attr.CellAlign,
			"valign": attr.CellVerticalAlign,
		},
	}
}

// AllowGlobalStandard returns a fresh filter to copy into a builder's Allow map
// to enable basic global attributes via [sanitize.AllTags].
func AllowGlobalStandard() sanitize.Filter {
	return sanitize.Filter{
		sanitize.AllTags: {
			"dir":   attr.Dir,
			"lang":  attr.Lang,
			"id":    attr.ID,
			"title": attr.FreeText,
		},
	}
}
