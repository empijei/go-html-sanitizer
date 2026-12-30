//go:build !js || !wasm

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

	"github.com/empijei/srpc"
)

//go:embed index.html
var indexHTML string

//go:embed app.js
var appJS string

//go:embed favicon.svg
var faviconSVG string

var SanitizeEP = srpc.NewEndpointJSON[Response, string](http.MethodPost, "/api/sanitize.json")

func main() {
	eng, err := newEngine()
	if err != nil {
		panic(err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}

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

		page := strings.Replace(indexHTML,
			`<meta name="playground-mode" content="wasm">`,
			`<meta name="playground-mode" content="http">`,
			1)
		page = strings.Replace(page,
			`<script type="module" src="./app.js">`,
			`<script type="module" src="./app.js" nonce="`+nonce+`">`,
			1)
		_, _ = io.WriteString(w, page)
	})
	mux.HandleFunc("/app.js", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		_, _ = io.WriteString(w, appJS)
	})
	mux.HandleFunc("/favicon.svg", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Type", "image/svg+xml")
		_, _ = io.WriteString(w, faviconSVG)
	})

	SanitizeEP.Register(mux, func(_ context.Context, req string) (Response, error) {
		return eng.sanitize(req, true), nil
	})

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, maxInputBytes)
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
