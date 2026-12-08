func getInvoice(w http.ResponseWriter, r *http.Request) {
    id := chi.URLParam(r, "id")
    var invoice Invoice
    db.QueryRow("SELECT id,total FROM invoices WHERE id = ?", id).Scan(&invoice.ID, &invoice.Total)
    json.NewEncoder(w).Encode(invoice) // VULN:CWE-639
}
