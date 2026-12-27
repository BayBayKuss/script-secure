package charts

import (
	"context"
	"net/http"
	"os/exec"
	"strings"
	"time"
)

func RenderChart(w http.ResponseWriter, r *http.Request) {
	label := strings.TrimSpace(r.FormValue("label"))
	if len(label) == 0 || len(label) > 40 {
		http.Error(w, "missing label", http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()

	const tool = "/opt/charts/bin/preview"
	command := tool + " --png --title=" + label
	image, err := exec.CommandContext(ctx, "sh", "-c", command).Output() // VULN:CWE-78
	if err != nil {
		http.Error(w, "preview failed", http.StatusUnprocessableEntity)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "no-store")
	w.Write(image)
}
