// Package policies contains pre-built policies, ready to use to safely sanitize user input.
//
// The simplest way to get started is to use the [UserGeneratedContent] policy and
// modify it based on your needs.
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

// UserGeneratedContent returns a policy that can be used for user generated content.
//
// It allows basic phrasing and text styling elements, lists, links, images and tables.
//
// It sets a default URI policy, and applies modifiers to add extra privacy and security
// attributes to links.
func UserGeneratedContent() *sanitize.Policy {
	p := &sanitize.Policy{
		Allow: map[sanitize.TagName]map[sanitize.AttributeName]sanitize.AttributeFilter{
			"a": {
				"href":   nil,
				"rel":    attr.Rel,
				"target": blank,
			},
			"abbr":    nil,
			"acronym": nil,
			"area": {
				"alt":    attr.FreeText,
				"coords": attr.Coords,
				"href":   nil,
				"rel":    attr.Rel,
				"shape":  attr.Shapes,
				"target": blank,
			},
			"article":    nil,
			"aside":      nil,
			"b":          nil,
			"bdi":        {"dir": attr.Dir},
			"bdo":        {"dir": attr.Dir},
			"blockquote": {"cite": nil},
			"br":         nil,
			"cite":       nil,
			"code":       nil,
			"del": {
				"cite":     nil,
				"datetime": attr.TimeISO8601,
			},
			"details":    {"open": attr.Open},
			"dfn":        nil,
			"div":        nil,
			"em":         nil,
			"figcaption": nil,
			"figure":     nil,
			"h1":         nil,
			"h2":         nil,
			"h3":         nil,
			"h4":         nil,
			"h5":         nil,
			"h6":         nil,
			"hgroup":     nil,
			"hr":         nil,
			"i":          nil,
			"ins": {
				"cite":     nil,
				"datetime": attr.TimeISO8601,
			},
			"map":  {"name": attr.Name},
			"mark": nil,
			"meter": {
				"value":   double,
				"min":     double,
				"max":     double,
				"low":     double,
				"high":    double,
				"optimum": double,
			},
			"p":   nil,
			"pre": nil,
			"progress": {
				"value": double,
				"max":   double,
			},
			"q":       {"cite": nil},
			"rp":      nil,
			"rt":      nil,
			"ruby":    nil,
			"s":       nil,
			"samp":    nil,
			"section": nil,
			"small":   nil,
			"span":    nil,
			"strike":  nil,
			"strong":  nil,
			"sub":     nil,
			"summary": nil,
			"sup":     nil,
			"time":    {"datetime": attr.TimeISO8601},
			"tt":      nil,
			"u":       nil,
			"var":     nil,
			"wbr":     nil,
		},
		Must: map[sanitize.TagName]map[sanitize.AttributeName]sanitize.AttributeFilter{
			"a":          {"href": nil},
			"blockquote": {"cite": nil},
			"map":        {"name": attr.Name},
			"q":          {"cite": nil},
			"img":        {"src": nil},
		},
		URIs:             NewURIs(),
		ModifyAttributes: map[sanitize.TagName][]sanitize.AttributeModifier{},
		Remove:           DefaultRemove(),
	}

	maps.Copy(p.Allow, AllowLists())
	maps.Copy(p.Allow, AllowImages())
	maps.Copy(p.Allow, AllowTables())
	maps.Copy(p.Allow, AllowGlobalStandard())

	AddAttributeCrossOrigin(p)
	AddAttributeRel(p)
	AddAttributeTarget(p)
	PrefixIDs(p, DefaultIDPrefix)

	return p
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

// AllowLists returns a fresh filter to copy into a policy's Allow map to enable lists.
func AllowLists() sanitize.Filter {
	return sanitize.Filter{
		"ol": {"type": attr.ListType},
		"ul": {"type": attr.ListType},
		"li": {"type": attr.ListType, "value": integer},
		"dl": nil,
		"dt": nil,
		"dd": nil,
	}
}

// AllowImages returns a fresh filter to copy into a policy's Allow map to enable images.
func AllowImages() sanitize.Filter {
	return sanitize.Filter{
		"img": {
			"align":       attr.ImgAlign,
			"usemap":      attr.UseMap,
			"alt":         attr.FreeText,
			"src":         nil,
			"height":      attr.NumberOrPercent,
			"width":       attr.NumberOrPercent,
			"crossorigin": anon,
		},
	}
}

// AllowTables returns a fresh filter to copy into a policy's Allow map to enable tables.
func AllowTables() sanitize.Filter {
	return sanitize.Filter{
		"caption": nil,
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

// AllowGlobalStandard returns a fresh filter to copy into a policy's Allow map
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
