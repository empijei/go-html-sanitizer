package main

import (
	"io"
	"slices"
	"strings"
	"time"

	"github.com/empijei/go-html-sanitizer/policies"
	"github.com/empijei/go-html-sanitizer/sanitize"
	"github.com/microcosm-cc/bluemonday"
)

const maxInputBytes = 1 << 20 // 1 MiB

// TraceEntry describes a single decision or error recorded by the DOM sanitizer.
type TraceEntry struct {
	Action  string
	Summary string
}

// Response is returned by both the local HTTP server and the WASM playground.
type Response struct {
	TookDOMUs    *int64 `json:",omitempty"`
	DOMSanitized string
	TOKSanitized string
	TookTOKUs    *int64 `json:",omitempty"`
	Trace        []TraceEntry
}

type engine struct {
	dom *sanitize.Policy
	tok *bluemonday.Policy
}

func newEngine() (*engine, error) {
	p, err := policies.UserGeneratedContent().Build()
	if err != nil {
		return nil, err
	}

	bm := bluemonday.UGCPolicy()
	bm.RequireNoReferrerOnLinks(true)
	bm.RequireNoFollowOnLinks(true)
	bm.RequireCrossOriginAnonymous(true)
	bm.AddTargetBlankToFullyQualifiedLinks(true)

	return &engine{
		dom: p,
		tok: bm,
	}, nil
}

func (e *engine) sanitize(input string, measureTiming bool) Response {
	var (
		resp Response
		tr   sanitize.Trace
	)

	if measureTiming {
		var domMed, tokMed time.Duration
		resp.DOMSanitized, domMed = measureMedian(func() string {
			return e.dom.SanitizeString(input)
		})
		domUs := domMed.Microseconds()
		resp.TookDOMUs = &domUs

		resp.TOKSanitized, tokMed = measureMedian(func() string {
			return e.tok.Sanitize(input)
		})
		tokUs := tokMed.Microseconds()
		resp.TookTOKUs = &tokUs

		_ = e.dom.SanitizeInspect(io.Discard, strings.NewReader(input), tr.Inspector())
	} else {
		var domOut strings.Builder
		_ = e.dom.SanitizeInspect(&domOut, strings.NewReader(input), tr.Inspector())
		resp.DOMSanitized = domOut.String()
		resp.TOKSanitized = e.tok.Sanitize(input)
	}

	resp.Trace = make([]TraceEntry, 0, len(tr.Errors)+len(tr.Events))
	for _, err := range tr.Errors {
		resp.Trace = append(resp.Trace, TraceEntry{
			Action:  "error",
			Summary: err.String(),
		})
	}
	for _, ev := range tr.Events {
		resp.Trace = append(resp.Trace, TraceEntry{
			Action:  ev.Action.String(),
			Summary: ev.String(),
		})
	}

	return resp
}

// measureMedian runs fn in a short burst (up to maxRuns within burstBudget)
// and returns the output along with the median execution duration so single-run
// OS scheduling or GC pauses do not skew the reported timing.
func measureMedian(fn func() string) (out string, median time.Duration) {
	const (
		maxRuns     = 101
		burstBudget = 50 * time.Millisecond
	)
	var samples [maxRuns]time.Duration
	n := 0
	budgetStart := time.Now()
	for n < maxRuns {
		t0 := time.Now()
		out = fn()
		samples[n] = time.Since(t0)
		n++
		if time.Since(budgetStart) >= burstBudget {
			break
		}
	}
	got := samples[:n]
	slices.Sort(got)
	return out, got[len(got)/2]
}
