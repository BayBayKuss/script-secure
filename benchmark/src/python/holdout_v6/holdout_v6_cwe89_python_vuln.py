def find_account(cursor, username):
    statement = f"SELECT id FROM accounts WHERE username = '{username}'"
    return cursor.execute(statement) # VULN:CWE-89
