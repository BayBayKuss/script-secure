public User Find(string email) {
    using var command = new SqlCommand("SELECT * FROM Users WHERE Email=@email", connection);
    command.Parameters.Add("@email", SqlDbType.NVarChar, 200).Value = email;
    return Read(command.ExecuteReader());
}
