// Package main implements a simple playground to test out the sanitizer.
package main

import (
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/empijei/go-html-sanitizer/policies"
	"github.com/empijei/go-html-sanitizer/sanitize"
	"github.com/empijei/srpc"
	"github.com/microcosm-cc/bluemonday"
)

//go:embed index.html
var indexHTML string

type TraceEntry struct {
	Action  string
	Summary string
}

type Response struct {
	TookDOMUs    int64
	DOMSanitized string
	TOKSanitized string
	TookTOKUs    int64
	Trace        []TraceEntry
}

var SanitizeEP = srpc.NewEndpointJSON[Response, string](http.MethodPost, "/api/sanitize.json")

func main() {
	bm := bluemonday.UGCPolicy()
	bm.RequireNoReferrerOnLinks(true)
	bm.RequireNoFollowOnLinks(true)
	bm.RequireCrossOriginAnonymous(true)
	bm.AddTargetBlankToFullyQualifiedLinks(true)

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		var rawNonce [16]byte
		_, _ = rand.Read(rawNonce[:])
		nonce := base64.RawStdEncoding.EncodeToString(rawNonce[:])

		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		// Omit frame-ancestors from CSP because browsers inherit the parent CSP
		// into about:srcdoc preview iframes (blocking them under 'none' and, with
		// sandbox="", under 'self' in WebKit). X-Frame-Options protects "/" itself.
		w.Header().Set("Content-Security-Policy",
			"script-src 'nonce-"+nonce+"' 'strict-dynamic'; object-src 'none'; base-uri 'none'")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, strings.ReplaceAll(indexHTML, "__CSP_NONCE__", nonce))
	})
	p, err := policies.UserGeneratedContent().Build()
	if err != nil {
		panic(err)
	}
	SanitizeEP.Register(mux, func(_ context.Context, req string) (Response, error) {
		var resp Response

		start := time.Now()
		resp.DOMSanitized = p.SanitizeString(req)
		resp.TookDOMUs = time.Since(start).Microseconds()

		var tr sanitize.Trace
		_ = p.SanitizeInspect(io.Discard, strings.NewReader(req), tr.Inspector())
		resp.Trace = make([]TraceEntry, 0, len(tr.Errors)+len(tr.Events))
		for _, e := range tr.Errors {
			resp.Trace = append(resp.Trace, TraceEntry{
				Action:  "error",
				Summary: e.String(),
			})
		}
		for _, ev := range tr.Events {
			resp.Trace = append(resp.Trace, TraceEntry{
				Action:  ev.Action.String(),
				Summary: ev.String(),
			})
		}

		start = time.Now()
		resp.TOKSanitized = bm.Sanitize(req)
		resp.TookTOKUs = time.Since(start).Microseconds()

		return resp, nil
	})
	const maxRequestBytes = 1 << 20 // 1 MiB
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, maxRequestBytes)
		mux.ServeHTTP(w, r)
	})
	addr := "localhost:8042"
	srv := &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	fmt.Println("Listening on http://" + addr)
	if err := srv.ListenAndServe(); err != nil {
		fmt.Println("Server error:", err)
	}
}
