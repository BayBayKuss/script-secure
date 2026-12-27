func welcome(w http.ResponseWriter, r *http.Request) {
    name := r.URL.Query().Get("name")
    fmt.Fprintf(w, "<h1>Welcome %s</h1>", name) // VULN:CWE-79
}
