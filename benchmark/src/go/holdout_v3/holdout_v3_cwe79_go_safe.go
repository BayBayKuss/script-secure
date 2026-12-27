func welcome(w http.ResponseWriter, r *http.Request) {
    name := r.URL.Query().Get("name")
    w.Header().Set("Content-Type", "text/html; charset=utf-8")
    template.Must(template.New("welcome").Parse("<h1>Welcome {{.}}</h1>")).Execute(w, name)
}
