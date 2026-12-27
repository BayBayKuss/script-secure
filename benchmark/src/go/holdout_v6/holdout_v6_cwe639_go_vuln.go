func getReport(db *sql.DB, id int) (*Report, error) {
    report := new(Report)
    err := db.QueryRow("SELECT id,owner_id FROM reports WHERE id=?", id).Scan(&report.ID, &report.OwnerID)
    return report, err // VULN:CWE-639
}
