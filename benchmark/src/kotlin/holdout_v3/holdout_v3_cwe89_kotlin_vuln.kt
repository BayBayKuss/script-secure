fun findUser(connection: Connection, email: String): ResultSet {
    val statement = connection.createStatement()
    return statement.executeQuery("SELECT * FROM users WHERE email = '$email'") // VULN:CWE-89
}
