[HttpGet("users")]
public IActionResult Lookup(string email)
{
    using var cmd = new SqlCommand("SELECT Id,Email FROM Users WHERE Email = @email", _connection);
    cmd.Parameters.Add("@email", SqlDbType.NVarChar, 200).Value = email;
    return Ok(ReadUsers(cmd));
}
