package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestEngineSanitize(t *testing.T) {
	eng, err := newEngine()
	if err != nil {
		t.Fatalf("newEngine() failed: %v", err)
	}

	const input = `<h1>Test</h1><img src=x onerror=alert(1)>`

	t.Run("without timing", func(t *testing.T) {
		resp := eng.sanitize(input, false)
		if resp.TookDOMUs != nil || resp.TookTOKUs != nil {
			t.Fatalf("expected nil timings when measureTiming=false, got dom=%v tok=%v", resp.TookDOMUs, resp.TookTOKUs)
		}
		if !strings.Contains(resp.DOMSanitized, `<h1>Test</h1>`) {
			t.Errorf("unexpected DOMSanitized: %q", resp.DOMSanitized)
		}
		if strings.Contains(resp.DOMSanitized, "onerror") {
			t.Errorf("DOMSanitized still contains onerror: %q", resp.DOMSanitized)
		}
		if resp.TOKSanitized == "" {
			t.Errorf("expected non-empty TOKSanitized")
		}
		if len(resp.Trace) == 0 {
			t.Errorf("expected non-empty Trace")
		}

		raw, err := json.Marshal(resp)
		if err != nil {
			t.Fatalf("json.Marshal failed: %v", err)
		}
		if strings.Contains(string(raw), "TookDOMUs") || strings.Contains(string(raw), "TookTOKUs") {
			t.Errorf("expected timing fields omitted from JSON, got: %s", raw)
		}
	})

	t.Run("with timing", func(t *testing.T) {
		resp := eng.sanitize(input, true)
		if resp.TookDOMUs == nil || resp.TookTOKUs == nil {
			t.Fatalf("expected non-nil timings when measureTiming=true, got dom=%v tok=%v", resp.TookDOMUs, resp.TookTOKUs)
		}
		noTiming := eng.sanitize(input, false)
		if resp.DOMSanitized != noTiming.DOMSanitized {
			t.Errorf("DOMSanitized mismatch: timed=%q untimed=%q", resp.DOMSanitized, noTiming.DOMSanitized)
		}
		if resp.TOKSanitized != noTiming.TOKSanitized {
			t.Errorf("TOKSanitized mismatch: timed=%q untimed=%q", resp.TOKSanitized, noTiming.TOKSanitized)
		}
	})
}
