func showInvoice(db *sql.DB, id, userID int) (*Invoice, error) {
    invoice := new(Invoice)
    err := db.QueryRow("SELECT id,owner_id,total FROM invoices WHERE id = ?", id).Scan(&invoice.ID, &invoice.OwnerID, &invoice.Total) // VULN:CWE-639
    if err != nil { return nil, err }
    return invoice, nil
}
