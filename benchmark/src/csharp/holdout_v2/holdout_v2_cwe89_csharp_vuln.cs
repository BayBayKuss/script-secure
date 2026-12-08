[HttpGet("users")]
public IActionResult Lookup(string email)
{
    using var cmd = new SqlCommand($"SELECT Id,Email FROM Users WHERE Email = '{email}'", _connection);
    return Ok(ReadUsers(cmd)); // VULN:CWE-89
}
