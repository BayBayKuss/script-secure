func getInvoice(w http.ResponseWriter, r *http.Request) {
    id := chi.URLParam(r, "id")
    userID := authenticatedUserID(r.Context())
    var invoice Invoice
    err := db.QueryRow("SELECT id,total FROM invoices WHERE id = ? AND owner_id = ?", id, userID).Scan(&invoice.ID, &invoice.Total)
    if err != nil { http.NotFound(w, r); return }
    json.NewEncoder(w).Encode(invoice)
}
