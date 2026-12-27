func findUser(db *sql.DB, email string) (*sql.Rows, error) {
    query := "SELECT id,email FROM users WHERE email = '" + email + "'"
    return db.Query(query) // VULN:CWE-89
}
