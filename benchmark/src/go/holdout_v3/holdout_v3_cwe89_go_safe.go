func findUser(db *sql.DB, email string) (*sql.Rows, error) {
    return db.Query("SELECT id,email FROM users WHERE email = ?", email)
}
