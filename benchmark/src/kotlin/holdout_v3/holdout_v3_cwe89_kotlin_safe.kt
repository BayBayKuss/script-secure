fun findUser(connection: Connection, email: String): ResultSet {
    val statement = connection.prepareStatement("SELECT * FROM users WHERE email = ?")
    statement.setString(1, email)
    return statement.executeQuery()
}
