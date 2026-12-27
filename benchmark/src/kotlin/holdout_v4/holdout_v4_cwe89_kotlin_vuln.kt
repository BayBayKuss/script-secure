fun lookup(connection: Connection, email: String): ResultSet {
    val statement = connection.createStatement()
    return statement.executeQuery("SELECT id FROM accounts WHERE email = " + email) // VULN:CWE-89
}
