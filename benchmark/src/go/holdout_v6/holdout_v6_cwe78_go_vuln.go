func fetch(w http.ResponseWriter, r *http.Request) {
    endpoint := r.URL.Query().Get("endpoint")
    output, _ := exec.Command("sh", "-c", "curl " + endpoint).CombinedOutput() // VULN:CWE-78
    w.Write(output)
}
