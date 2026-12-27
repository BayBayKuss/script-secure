func download(w http.ResponseWriter, r *http.Request, root string) {
    name := r.URL.Query().Get("name")
    http.ServeFile(w, r, filepath.Join(root, name)) // VULN:CWE-22
}
