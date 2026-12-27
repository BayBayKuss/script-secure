func lookup(db *sql.DB, email string) (*sql.Rows, error) {
    return db.Query("SELECT id FROM accounts WHERE email = ?", email)
}
