package journal

import (
	"database/sql"
	"net/http"
	"strconv"
)

type AccountKey struct{}

type Journal struct {
	DB *sql.DB
}

func (j Journal) Delete(w http.ResponseWriter, r *http.Request) {
	actor, ok := r.Context().Value(AccountKey{}).(int64)
	if !ok || actor <= 0 {
		http.Error(w, "sign in", http.StatusUnauthorized)
		return
	}
	entry, err := strconv.ParseInt(r.PathValue("entry"), 10, 64)
	if err != nil || entry <= 0 {
		http.NotFound(w, r)
		return
	}
	query := "DELETE FROM personal_entries WHERE id = $1 AND author_id = $2"
	result, err := j.DB.ExecContext(r.Context(), query, entry, actor)
	if err != nil {
		http.Error(w, "storage error", http.StatusInternalServerError)
		return
	}
	count, err := result.RowsAffected()
	if err != nil || count == 0 {
		http.NotFound(w, r)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
