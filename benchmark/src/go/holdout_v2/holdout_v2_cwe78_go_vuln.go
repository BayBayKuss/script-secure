func ping(w http.ResponseWriter, r *http.Request) {
    host := r.URL.Query().Get("host")
    cmd := exec.Command("sh", "-c", "ping -c 1 "+host)
    output, _ := cmd.Output() // VULN:CWE-78
    w.Write(output)
}
