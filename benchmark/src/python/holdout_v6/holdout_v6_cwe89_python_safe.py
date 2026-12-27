def find_account(cursor, username):
    return cursor.execute("SELECT id FROM accounts WHERE username = ?", (username,))
