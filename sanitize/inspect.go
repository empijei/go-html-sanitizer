package sanitize

import (
	"fmt"
	"io"
	"slices"
	"strings"

	"golang.org/x/net/html"
)

// Inspector observes sanitization errors and keep/drop/modify decisions.
//
// Passing a nil Inspector (or leaving callbacks nil) adds zero allocations on
// the sanitization hot path.
type Inspector struct {
	// OnError is called when parsing, sanitization, rendering, or a custom
	// callback fails. Safe to enable in production (fires only on errors).
	OnError func(msg string, err error)
	// OnEvent is called for every node, attribute, modifier, and style decision
	// during sanitization. Intended for debugging, tests, and tooling; leave nil
	// in hot production paths.
	OnEvent func(Event)
}

// EventAction describes what the sanitizer did to a node, attribute, or style declaration.
type EventAction uint8

const (
	// ActionKept indicates a node, attribute, or style declaration was kept.
	ActionKept EventAction = iota
	// ActionDropped indicates a non-element node, attribute, or style declaration was dropped.
	ActionDropped
	// ActionUnwrapped indicates an element tag was removed while promoting its children.
	ActionUnwrapped
	// ActionRemoved indicates an element and its entire subtree were removed (or replaced with text).
	ActionRemoved
	// ActionStrippedChildren indicates an allowed literal-child element had all its children removed.
	ActionStrippedChildren
	// ActionModified indicates an attribute was added, updated, or removed by PolicyBuilder.ModifyAttributes.
	ActionModified
)

// String returns a short human-readable label for the action.
func (a EventAction) String() string {
	switch a {
	case ActionKept:
		return "kept"
	case ActionDropped:
		return "dropped"
	case ActionUnwrapped:
		return "unwrapped"
	case ActionRemoved:
		return "removed"
	case ActionStrippedChildren:
		return "stripped-children"
	case ActionModified:
		return "modified"
	default:
		return "unknown"
	}
}

// Reason explains why the sanitizer took an [EventAction].
type Reason uint8

const (
	// ReasonAllowed indicates an element tag matched PolicyBuilder.Allow.
	ReasonAllowed Reason = iota
	// ReasonInRemoveList indicates an element and its subtree matched PolicyBuilder.Remove.
	ReasonInRemoveList
	// ReasonForeignNamespace indicates a non-HTML namespace subtree (e.g. SVG or MathML) was removed.
	ReasonForeignNamespace
	// ReasonTagNotAllowed indicates an element tag was not in PolicyBuilder.Allow and was unwrapped.
	ReasonTagNotAllowed
	// ReasonPlaintextUnwrapped indicates a <plaintext> element was unwrapped because it is never emitted.
	ReasonPlaintextUnwrapped
	// ReasonMissingMustAttr indicates an allowed element was unwrapped because a PolicyBuilder.Must attribute was missing.
	ReasonMissingMustAttr
	// ReasonNonElementNode indicates a non-element node (such as a comment or doctype) was dropped.
	ReasonNonElementNode
	// ReasonLiteralChildTag indicates an allowed rawtext/literal-child element had its children stripped.
	ReasonLiteralChildTag
	// ReasonAllowedByTag indicates an attribute was kept by a tag-specific PolicyBuilder.Allow rule.
	ReasonAllowedByTag
	// ReasonAllowedByMust indicates an attribute was kept by a PolicyBuilder.Must rule.
	ReasonAllowedByMust
	// ReasonAllowedByAllTags indicates an attribute was kept by a PolicyBuilder.Allow[AllTags] rule.
	ReasonAllowedByAllTags
	// ReasonAllowedByStyle indicates a "style" attribute was kept because PolicyBuilder.Style is enabled.
	ReasonAllowedByStyle
	// ReasonDuplicateAttr indicates a duplicate attribute occurrence was dropped.
	ReasonDuplicateAttr
	// ReasonDefaultURIPolicy indicates a URI attribute was dropped because PolicyBuilder.URIs is nil.
	ReasonDefaultURIPolicy
	// ReasonURIRejected indicates a URI attribute was rejected by PolicyBuilder.URIs.
	ReasonURIRejected
	// ReasonAttrNotAllowed indicates an attribute was not permitted by Allow, Must, AllTags, or Style.
	ReasonAttrNotAllowed
	// ReasonAttrFilterRejected indicates an attribute failed its AttributeFilter predicate.
	ReasonAttrFilterRejected
	// ReasonModifiedByPolicy indicates an attribute was added, changed, or removed by PolicyBuilder.ModifyAttributes.
	ReasonModifiedByPolicy
	// ReasonStyleAllowed indicates a CSS declaration inside a "style" attribute was kept by PolicyBuilder.Style.
	ReasonStyleAllowed
	// ReasonStyleUnsafe indicates a CSS declaration was blocked by built-in unsafe CSS screening.
	ReasonStyleUnsafe
	// ReasonStyleFilterRejected indicates a CSS declaration was rejected by PolicyBuilder.Style.
	ReasonStyleFilterRejected
	// ReasonStyleMalformed indicates a malformed CSS declaration or comment was discarded.
	ReasonStyleMalformed
)

// String returns a concise explanation of the reason.
func (r Reason) String() string {
	switch r {
	case ReasonAllowed:
		return "tag allowed"
	case ReasonInRemoveList:
		return "tag in Remove list"
	case ReasonForeignNamespace:
		return "foreign namespace dropped"
	case ReasonTagNotAllowed:
		return "tag not in Allow"
	case ReasonPlaintextUnwrapped:
		return "plaintext tag never emitted"
	case ReasonMissingMustAttr:
		return "missing required Must attribute"
	case ReasonNonElementNode:
		return "non-element node removed"
	case ReasonLiteralChildTag:
		return "literal-child element children stripped"
	case ReasonAllowedByTag:
		return "attribute allowed by tag rule"
	case ReasonAllowedByMust:
		return "attribute allowed by Must rule"
	case ReasonAllowedByAllTags:
		return "attribute allowed by AllTags rule"
	case ReasonAllowedByStyle:
		return "style attribute allowed by Style filter"
	case ReasonDuplicateAttr:
		return "duplicate attribute"
	case ReasonDefaultURIPolicy:
		return "blocked by default nil URIs policy"
	case ReasonURIRejected:
		return "rejected by URIs policy"
	case ReasonAttrNotAllowed:
		return "attribute not allowed"
	case ReasonAttrFilterRejected:
		return "rejected by attribute filter"
	case ReasonModifiedByPolicy:
		return "modified by attribute modifier"
	case ReasonStyleAllowed:
		return "style declaration allowed"
	case ReasonStyleUnsafe:
		return "unsafe CSS construct blocked"
	case ReasonStyleFilterRejected:
		return "rejected by Style filter"
	case ReasonStyleMalformed:
		return "malformed CSS declaration"
	default:
		return "unknown"
	}
}

// Event describes a single keep, drop, unwrap, remove, or modify decision made
// during [Policy.SanitizeInspect].
type Event struct {
	// Action is the decision taken by the sanitizer.
	Action EventAction
	// Reason explains why Action was taken.
	Reason Reason
	// Tag is the lowercase HTML element tag name, or a node type label
	// (such as "comment" or "doctype") when Reason is [ReasonNonElementNode].
	Tag TagName
	// Attr is the attribute name (or "namespace:key") for attribute, style,
	// modifier, and missing-Must events; empty for element-only events.
	Attr AttributeName
	// Value is the attribute value associated with Attr, when applicable.
	Value string
	// Style is the parsed CSS declaration for style-declaration events
	// (non-empty Property indicates a style declaration event).
	Style StyleToken
	// Detail provides optional human-readable context (such as a URI rejection
	// explanation from [ExplainingURIs] or a modifier diff summary).
	Detail string
}

// String formats the event as a human-readable diagnostic line.
func (e Event) String() string {
	var sb strings.Builder
	sb.WriteString(e.Action.String())
	sb.WriteByte(' ')
	switch {
	case e.Style.Property != "":
		fmt.Fprintf(&sb, "style %s=%q on <%s>", e.Style.Property, e.Style.Expression, e.Tag)
		if e.Style.Important {
			sb.WriteString(" !important")
		}
	case e.Attr != "":
		if e.Tag != "" {
			fmt.Fprintf(&sb, "<%s %s", e.Tag, e.Attr)
		} else {
			sb.WriteString(e.Attr)
		}
		if e.Value != "" {
			fmt.Fprintf(&sb, "=%q", e.Value)
		}
		if e.Tag != "" {
			sb.WriteByte('>')
		}
	case e.Tag != "":
		if e.Reason == ReasonNonElementNode {
			sb.WriteString(e.Tag)
		} else {
			fmt.Fprintf(&sb, "<%s>", e.Tag)
		}
	default:
		sb.WriteString("node")
	}
	sb.WriteString(": ")
	sb.WriteString(e.Reason.String())
	if e.Detail != "" {
		sb.WriteString(" (")
		sb.WriteString(e.Detail)
		sb.WriteByte(')')
	}
	return sb.String()
}

// TraceError records an error reported via [Inspector.OnError].
type TraceError struct {
	// Msg identifies the phase where the error occurred (e.g. "parse", "sanitize", "render").
	Msg string
	// Err is the underlying error.
	Err error
}

// String formats the error entry.
func (e TraceError) String() string {
	return fmt.Sprintf("error [%s]: %v", e.Msg, e.Err)
}

// Trace collects errors and decision events from [Policy.SanitizeInspect].
type Trace struct {
	// Errors holds all errors reported to [Inspector.OnError], in order.
	Errors []TraceError
	// Events holds all decision events reported to [Inspector.OnEvent], in order.
	Events []Event
}

// Inspector returns an [*Inspector] wired to append all errors and events into t.
func (t *Trace) Inspector() *Inspector {
	return &Inspector{
		OnError: func(msg string, err error) {
			t.Errors = append(t.Errors, TraceError{Msg: msg, Err: err})
		},
		OnEvent: func(e Event) {
			t.Events = append(t.Events, e)
		},
	}
}

// String formats all collected errors and events, one per line.
func (t *Trace) String() string {
	var sb strings.Builder
	for _, err := range t.Errors {
		sb.WriteString(err.String())
		sb.WriteByte('\n')
	}
	for _, ev := range t.Events {
		sb.WriteString(ev.String())
		sb.WriteByte('\n')
	}
	return sb.String()
}

// LogInspector returns an [*Inspector] that writes human-readable error and
// decision lines to w.
func LogInspector(w io.Writer) *Inspector {
	if w == nil {
		return &Inspector{}
	}
	return &Inspector{
		OnError: func(msg string, err error) {
			_, _ = fmt.Fprintf(w, "error [%s]: %v\n", msg, err)
		},
		OnEvent: func(e Event) {
			_, _ = fmt.Fprintln(w, e.String())
		},
	}
}

func nodeTypeName(t html.NodeType) string {
	switch t {
	case html.CommentNode:
		return "comment"
	case html.DoctypeNode:
		return "doctype"
	case html.DocumentNode:
		return "document"
	case html.RawNode:
		return "raw"
	case html.ErrorNode:
		return "error"
	default:
		return "node"
	}
}

// emitModifierDiff reports attributes added, changed, or removed by PolicyBuilder.ModifyAttributes.
// Only called when Inspector.OnEvent is non-nil.
func emitModifierDiff(tag TagName, before, after []html.Attribute, onEvent func(Event)) {
	beforeMap := make(map[string]string, len(before))
	for _, a := range before {
		k := getKey(a)
		if _, exists := beforeMap[k]; !exists {
			beforeMap[k] = a.Val
		}
	}
	seenAfter := make(map[string]struct{}, len(after))
	for _, a := range after {
		k := getKey(a)
		if _, dup := seenAfter[k]; dup {
			continue
		}
		seenAfter[k] = struct{}{}
		oldVal, existed := beforeMap[k]
		if !existed {
			onEvent(Event{
				Action: ActionModified,
				Reason: ReasonModifiedByPolicy,
				Tag:    tag,
				Attr:   k,
				Value:  a.Val,
				Detail: "added by modifier",
			})
		} else if oldVal != a.Val {
			onEvent(Event{
				Action: ActionModified,
				Reason: ReasonModifiedByPolicy,
				Tag:    tag,
				Attr:   k,
				Value:  a.Val,
				Detail: fmt.Sprintf("changed from %q", oldVal),
			})
		}
	}
	var removed []string
	for k := range beforeMap {
		if _, stillPresent := seenAfter[k]; !stillPresent {
			removed = append(removed, k)
		}
	}
	slices.Sort(removed)
	for _, k := range removed {
		onEvent(Event{
			Action: ActionModified,
			Reason: ReasonModifiedByPolicy,
			Tag:    tag,
			Attr:   k,
			Value:  beforeMap[k],
			Detail: "removed by modifier",
		})
	}
}
