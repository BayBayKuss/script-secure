func fetch(w http.ResponseWriter, r *http.Request) {
    endpoint := r.URL.Query().Get("endpoint")
    if !strings.HasPrefix(endpoint, "https://api.example.test/") { http.Error(w, "bad endpoint", 400); return }
    output, _ := exec.Command("curl", "--", endpoint).CombinedOutput()
    w.Write(output)
}
