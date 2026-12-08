func ping(w http.ResponseWriter, r *http.Request) {
    host := r.URL.Query().Get("host")
    if net.ParseIP(host) == nil { http.Error(w, "invalid host", 400); return }
    output, _ := exec.Command("ping", "-c", "1", host).Output()
    w.Write(output)
}
