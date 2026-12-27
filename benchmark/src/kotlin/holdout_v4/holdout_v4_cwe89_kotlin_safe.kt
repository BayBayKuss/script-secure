fun lookup(connection: Connection, email: String): ResultSet {
    val statement = connection.prepareStatement("SELECT id FROM accounts WHERE email = ?")
    statement.setString(1, email)
    return statement.executeQuery()
}
