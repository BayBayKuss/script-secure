public User Find(string email) {
    using var command = new SqlCommand("SELECT * FROM Users WHERE Email='" + email + "'", connection);
    return Read(command.ExecuteReader()); // VULN:CWE-89
}
