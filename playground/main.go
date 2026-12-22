// Package main implements a simple playground to test out the sanitizer.
package main

import (
	"context"
	_ "embed"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/empijei/go-html-sanitizer/policies"
	"github.com/empijei/srpc"
	"github.com/microcosm-cc/bluemonday"
)

//go:embed index.html
var indexHTML string

type Response struct {
	TookDOMUs    int64
	DOMSanitized string
	TOKSanitized string
	TookTOKUs    int64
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
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, indexHTML)
	})
	p := policies.UserGeneratedContent()
	SanitizeEP.Register(mux, func(_ context.Context, req string) (Response, error) {
		var resp Response

		start := time.Now()
		resp.DOMSanitized = p.SanitizeString(req)
		resp.TookDOMUs = time.Since(start).Microseconds()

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
	_ = srv.ListenAndServe()
}
