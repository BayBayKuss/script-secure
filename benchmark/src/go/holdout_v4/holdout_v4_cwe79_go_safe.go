func profile(w http.ResponseWriter, r *http.Request) {
    bio := r.URL.Query().Get("bio")
    template.Must(template.New("p").Parse("<p>{{.}}</p>")).Execute(w, bio)
}
