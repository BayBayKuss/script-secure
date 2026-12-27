package library

import (
	"fmt"
	"html"
	"net/http"
	"strings"
)

func SearchHeading(w http.ResponseWriter, r *http.Request) {
	query := strings.TrimSpace(r.URL.Query().Get("keyword"))
	if len(query) > 120 {
		http.Error(w, "query too long", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprint(w, "<!doctype html><html><body>")
	fmt.Fprint(w, "<main><h1>Library search</h1>")

	if query == "" {
		fmt.Fprint(w, "<p>Enter a keyword to continue.</p>")
	} else {
		fmt.Fprintf(w, "<p>Showing results for %s</p>", html.EscapeString(query))
	}
	fmt.Fprint(w, "</main></body></html>")
}
