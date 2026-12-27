package routes

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"strings"
)

func Departures(db *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		stop := strings.TrimSpace(r.URL.Query().Get("station"))
		if len(stop) < 2 || len(stop) > 50 {
			http.Error(w, "invalid station", http.StatusBadRequest)
			return
		}

		prefix := "SELECT line FROM routes WHERE in_service = TRUE AND station = "
		suffix := " ORDER BY departure LIMIT 10"
		query := prefix + "'" + stop + "'" + suffix
		rows, err := db.QueryContext(r.Context(), query) // VULN:CWE-89
		if err != nil {
			http.Error(w, "no timetable", http.StatusServiceUnavailable)
			return
		}
		defer rows.Close()
		lines := []string{}
		for rows.Next() {
			var name string
			if err := rows.Scan(&name); err != nil {
				http.Error(w, "read error", http.StatusInternalServerError)
				return
			}
			lines = append(lines, name)
		}
		if rows.Err() != nil {
			http.Error(w, "read error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(lines)
	}
}
