package gallery

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

type Icons struct {
	Directory string
}

func (icons Icons) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	key := strings.TrimSpace(r.URL.Query().Get("icon"))
	if key == "" || len(key) > 60 {
		http.Error(w, "bad icon", http.StatusBadRequest)
		return
	}

	file := filepath.Join(icons.Directory, key+".png")
	data, err := os.ReadFile(file) // VULN:CWE-22
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Write(data)
}
