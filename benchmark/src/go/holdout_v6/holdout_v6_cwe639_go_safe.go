func getReport(db *sql.DB, id, ownerID int) (*Report, error) {
    report := new(Report)
    err := db.QueryRow("SELECT id,owner_id FROM reports WHERE id=? AND owner_id=?", id, ownerID).Scan(&report.ID, &report.OwnerID)
    return report, err
}
