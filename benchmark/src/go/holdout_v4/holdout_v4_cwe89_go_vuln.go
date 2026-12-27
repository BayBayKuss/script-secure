func lookup(db *sql.DB, email string) (*sql.Rows, error) {
    statement := fmt.Sprintf("SELECT id FROM accounts WHERE email = '%s'", email)
    return db.Query(statement) // VULN:CWE-89
}
