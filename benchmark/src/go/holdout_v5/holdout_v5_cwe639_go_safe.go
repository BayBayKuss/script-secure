func showInvoice(db *sql.DB, id, userID int) (*Invoice, error) {
    invoice := new(Invoice)
    err := db.QueryRow("SELECT id,owner_id,total FROM invoices WHERE id = ? AND owner_id = ?", id, userID).Scan(&invoice.ID, &invoice.OwnerID, &invoice.Total)
    if err != nil { return nil, err }
    return invoice, nil
}
