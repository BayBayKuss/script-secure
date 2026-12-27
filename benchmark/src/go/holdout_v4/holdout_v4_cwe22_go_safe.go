func download(w http.ResponseWriter, r *http.Request, root string) {
	base, err := filepath.EvalSymlinks(root)
	if err != nil { http.Error(w, "root unavailable", 500); return }
	target, err := filepath.EvalSymlinks(filepath.Join(base, r.URL.Query().Get("name")))
	if err != nil { http.NotFound(w, r); return }
	rel, err := filepath.Rel(base, target)
    if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) { http.Error(w, "bad path", 400); return }
    http.ServeFile(w, r, target)
}
